# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license.
"""The watcher: reads oracles' public logs, finds two attestations of one
pair, precision and time at two prices, and slashes the oracle's bond.

Each oracle it watches is a key, the places its format-2 attestations are
published (the signer's log, a web process's `/v2/log/raw`, or any other
record of them: a liquidation's witness copied out, another publisher), and
its bond log, which declares the bond's terms. A record counts only when its
signature is the key's over its message; what a record says beside its
message is ignored. Every record seen is kept (by key, pair, precision and
time, for `retain_days`), so two prices published hours apart, or by two
publishers, still meet.

On a conflict it slashes every coin of every bond the oracle declared, one
transaction each: half burned, the rest to `pay_to`, the fee paid in the
bond's asset from that half when the node takes it, else by the wallet in
`fee_asset`. A slash is checked by the bond's own rule
(`sequentia_contracts`) and run through its program by `seqc` before it is
sent.
"""

import collections
import http.client
import json
import math
import os
import socket
import sys
import threading
import time
import urllib.error
import urllib.request

from . import attestation as A
from . import bond as B
from . import rpc as R

CONFIG_KEYS = ("rpc", "wallet", "pay_to", "seqc", "fee_asset", "feerate", "state", "interval",
               "retain_days", "oracles", "timeout")
ORACLE_KEYS = ("name", "key", "logs", "bond_log", "bonds")
DEFAULT_TIMEOUT = 20.0
MAX_BYTES = 8 * 1024 * 1024
BOND_LOG_MAX_BYTES = 1 * 1024 * 1024
CHUNK_BYTES = 64 * 1024
MAX_BONDS_PER_ORACLE = 32
MAX_CHECKED = 100_000


def _check_timeout(value):
    if isinstance(value, bool):
        raise ValueError("timeout must be a finite positive number")
    t = float(value)
    if not math.isfinite(t) or t <= 0:
        raise ValueError("timeout must be a finite positive number")
    return t


def say(msg):
    print(f"sequentia-oracle-watcher: {msg}", file=sys.stderr, flush=True)


def load_config(path):
    with open(path) as f:
        cfg = json.load(f)
    odd = sorted(k for k in cfg if k not in CONFIG_KEYS and not k.startswith("_"))
    if odd:
        raise SystemExit(f"{path}: unknown setting(s) {', '.join(odd)}. It takes: {', '.join(CONFIG_KEYS)}")
    for k in ("rpc", "wallet", "oracles", "state"):
        if k not in cfg:
            raise SystemExit(f"{path}: `{k}` is required")
    R.check_wallet_name(cfg["wallet"])
    if "timeout" in cfg:
        try:
            _check_timeout(cfg["timeout"])
        except (ValueError, TypeError):
            raise SystemExit(f"{path}: `timeout` must be a finite positive number") from None
    for o in cfg["oracles"]:
        odd = sorted(k for k in o if k not in ORACLE_KEYS and not k.startswith("_"))
        if odd:
            raise SystemExit(f"an oracle takes {', '.join(ORACLE_KEYS)}; not {', '.join(odd)}")
        try:
            key = bytes.fromhex(o["key"])
        except (KeyError, ValueError, TypeError):
            key = b""
        if len(key) != 32 or not o.get("logs") or not (o.get("bond_log") or o.get("bonds")):
            raise SystemExit("each oracle needs its 32-byte `key`, its `logs` and its `bond_log` (or `bonds`)")
        for spec in o.get("bonds", []):
            try:
                _bond_from_spec(key, spec)
            except B.BondError as e:
                raise SystemExit(f"invalid pinned bond for {o.get('name', o['key'][:12])}: {e}") from None
    return cfg


def _bond_from_spec(key, spec):
    if not isinstance(spec, dict):
        raise B.BondError("a bond entry must be an object")
    if spec.get("kind") == "bond":
        b = B.Bond.from_record(spec)
        if b.key != bytes(key):
            raise B.BondError("pinned bond names another key")
        return b
    try:
        raw_notice = spec["notice"]
        seq = int(raw_notice, 16) if isinstance(raw_notice, str) else B.notice_sequence(int(raw_notice))
        b = B.Bond(key, spec["asset"], seq)
        b.spk(B.BONDED)
        b.spk(B.NOTICED)
        return b
    except B.BondError:
        raise
    except (KeyError, ValueError, TypeError) as e:
        raise B.BondError(str(e)) from None


def _build_tracked_opener(sockets):
    """Build a no-redirect urllib opener that records every underlying TCP/TLS
    socket in `sockets` as soon as it connects, so a hard wall-clock deadline
    can forcibly close an in-flight connection stalled mid-status or mid-header."""
    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a, **k):
            raise ValueError("the log redirected; refusing to follow")

    class _TrackedHTTPConn(http.client.HTTPConnection):
        def connect(self):
            super().connect()
            if self.sock is not None:
                sockets.append(self.sock)

    class _TrackedHTTPHandler(urllib.request.HTTPHandler):
        def http_open(self, req):
            return self.do_open(_TrackedHTTPConn, req)

    handlers = [_NoRedirect(), _TrackedHTTPHandler()]
    if hasattr(http.client, "HTTPSConnection"):
        class _TrackedHTTPSConn(http.client.HTTPSConnection):
            def connect(self):
                super().connect()
                if self.sock is not None:
                    sockets.append(self.sock)

        class _TrackedHTTPSHandler(urllib.request.HTTPSHandler):
            def https_open(self, req):
                return self.do_open(_TrackedHTTPSConn, req, context=self._context)

        handlers.append(_TrackedHTTPSHandler())
    return urllib.request.build_opener(*handlers)


def _close_sockets(sockets):
    for sock in list(sockets):
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            sock.close()
        except OSError:
            pass


def _set_response_timeout(resp, remaining):
    """Update the underlying socket timeout on an active urllib response so
    each chunk read obeys the overall monotonic fetch deadline."""
    fp = getattr(resp, "fp", None)
    for obj in (getattr(fp, "raw", None), fp, resp):
        sock = getattr(obj, "_sock", None)
        if sock is not None and hasattr(sock, "settimeout"):
            sock.settimeout(remaining)
            return


def _content_range_start(header):
    """Start byte offset from a `Content-Range: bytes START-END/TOTAL` header,
    or 0 when absent or unparseable."""
    if not header or not isinstance(header, str):
        return 0
    try:
        spec = header.strip().split(None, 1)[1]
        span = spec.split("/", 1)[0]
        if span == "*":
            return 0
        return max(0, int(span.split("-", 1)[0]))
    except (IndexError, ValueError):
        return 0


def _read_http_inner(opener, source, deadline, timeout, max_bytes, tail):
    headers = {"Range": f"bytes=-{max_bytes}"} if tail else {}
    for attempt in range(2):
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise TimeoutError(f"{source} exceeded {timeout:g}s deadline")
        req = urllib.request.Request(source, headers=headers)
        try:
            resp_ctx = opener.open(req, timeout=rem)
        except urllib.error.HTTPError as e:
            # An empty 0-byte file on servers such as nginx answers 416 to a
            # suffix Range request; retry once without Range under the same deadline.
            if tail and attempt == 0 and e.code == 416:
                headers = {}
                continue
            raise
        with resp_ctx as r:
            status = getattr(r, "status", None) or getattr(r, "code", 200)
            range_start = _content_range_start(r.headers.get("Content-Range")) if status == 206 else 0
            chunks = collections.deque()
            buf_len = 0
            total_read = 0
            read_chunk = getattr(r, "read1", r.read)
            while True:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    raise TimeoutError(f"{source} exceeded {timeout:g}s deadline")
                _set_response_timeout(r, rem)
                want = CHUNK_BYTES if tail else min(CHUNK_BYTES, max_bytes + 1 - total_read)
                chunk = read_chunk(max(1, want))
                if not chunk:
                    break
                total_read += len(chunk)
                if not tail and total_read > max_bytes:
                    raise ValueError(f"{source} answered more than {max_bytes} bytes")
                chunks.append(chunk)
                buf_len += len(chunk)
                if tail:
                    while chunks and buf_len - len(chunks[0]) >= max_bytes:
                        buf_len -= len(chunks.popleft())
            raw = b"".join(chunks)
            truncated = tail and (total_read > max_bytes or range_start > 0)
            if tail and len(raw) > max_bytes:
                raw = raw[-max_bytes:]
            return raw, truncated
    return b"", False


def _read_http(source, deadline, timeout, max_bytes, tail):
    """Read an HTTP(S) log under an inescapable wall-clock `deadline` covering
    connect, status line, headers, and body chunks."""
    sockets = []
    opener = _build_tracked_opener(sockets)
    box = {}

    def runner():
        try:
            box["ok"] = _read_http_inner(opener, source, deadline, timeout, max_bytes, tail)
        except BaseException as e:                   # noqa: BLE001
            box["err"] = e

    rem = deadline - time.monotonic()
    if rem <= 0:
        raise TimeoutError(f"{source} exceeded {timeout:g}s deadline")
    worker = threading.Thread(target=runner, daemon=True)
    worker.start()
    worker.join(timeout=rem)
    if worker.is_alive():
        _close_sockets(sockets)
        worker.join(timeout=0.05)
        raise TimeoutError(f"{source} exceeded {timeout:g}s deadline")
    if "err" in box:
        raise box["err"]
    return box.get("ok", (b"", False))


def fetch(source, timeout=DEFAULT_TIMEOUT, max_bytes=MAX_BYTES, tail=True):
    """The records at a path or an http(s) URL: newline-delimited JSON, a JSON
    list, or an object holding `attestations` or `log`.

    With `tail=True` (default, for growing attestation logs), responses larger
    than `max_bytes` keep the trailing `max_bytes` aligned to the next newline
    boundary. With `tail=False` (for `bond_log`), responses exceeding
    `max_bytes` raise `ValueError`."""
    timeout = _check_timeout(timeout)
    max_bytes = int(max_bytes)
    if max_bytes <= 0:
        raise ValueError("max_bytes must be positive")
    deadline = time.monotonic() + timeout
    truncated = False
    if source.startswith("http://") or source.startswith("https://"):
        raw, truncated = _read_http(source, deadline, timeout, max_bytes, tail)
    else:
        size = os.path.getsize(source)
        if not tail and size > max_bytes:
            raise ValueError(f"{source} is larger than {max_bytes} bytes")
        with open(source, "rb") as f:
            if tail and size > max_bytes:
                f.seek(size - max_bytes)
                truncated = True
            raw = f.read(max_bytes + 1 if not tail else max_bytes)
        if not tail and len(raw) > max_bytes:
            raise ValueError(f"{source} is larger than {max_bytes} bytes")
    if truncated:
        nl = raw.find(b"\n")
        if nl < 0:
            raise ValueError(f"{source} answered more than {max_bytes} bytes")
        raw = raw[nl + 1:]
        text = raw.decode("utf-8", errors="replace").strip()
    else:
        text = raw.decode("utf-8").strip()
    if not text:
        return []
    if not truncated and text[0] in "[{":
        try:
            v = json.loads(text)
        except json.JSONDecodeError:
            pass                     # newline-delimited JSON starts with { too
        else:
            if isinstance(v, dict):
                # An object that holds the records, or a log of one line: the
                # record itself (a bond log that declares its bond and has
                # nothing else yet is exactly that).
                v = v["attestations"] if "attestations" in v else v["log"] if "log" in v else [v]
            return [d for d in v if isinstance(d, dict)] if isinstance(v, list) else []
    out = []
    for line in text.splitlines():
        line = line.strip()
        if line:
            try:
                d = json.loads(line)
            except ValueError:
                continue
            if isinstance(d, dict):
                out.append(d)
    return out


def signed_by(key, d):
    """(feed, price, record) when `d` is a format-2 record that `key` signed,
    else None. Only the message and the signature are read."""
    try:
        m, s = bytes.fromhex(d["message"]), bytes.fromhex(d["signature"])
    except (KeyError, ValueError, TypeError):
        return None
    if len(m) != A.MESSAGE_LEN or m[0] != A.VERSION or m[1:33] != key or len(s) != 64:
        return None
    if not A.schnorr_verify(key, A.tagged_hash(A.TAG, m), s):
        return None
    price = int.from_bytes(m[97:105], "little")
    return B.feed_of(m), price, {"message": m.hex(), "signature": s.hex(),
                                 "time": int.from_bytes(m[106:110], "little")}


def indexed(seen, d):
    """Whether the record `d` is in the index exactly (its message and signature): one an
    earlier run verified and kept, which needs no second verification after a restart."""
    try:
        m = bytes.fromhex(d["message"])
        if len(m) != A.MESSAGE_LEN:
            return False
        r = seen.get(B.feed_of(m), {}).get(str(int.from_bytes(m[97:105], "little")))
    except (KeyError, ValueError, TypeError):
        return False
    return bool(r) and r.get("message") == d.get("message") and r.get("signature") == d.get("signature")


class Watcher:
    def __init__(self, cfg, node=None):
        self.cfg = cfg
        self.node = node or R.Node.from_config(cfg["rpc"], wallet=cfg["wallet"])
        self.state_path = cfg["state"]
        self.retain = float(cfg.get("retain_days", 40)) * 86400
        try:
            self.timeout = _check_timeout(cfg.get("timeout", DEFAULT_TIMEOUT))
        except (ValueError, TypeError):
            raise SystemExit("`timeout` must be a finite positive number") from None
        self.state = {"seen": {}, "conflicts": [], "slashed": {}, "bonds": {}}
        if os.path.exists(self.state_path):
            with open(self.state_path) as f:
                self.state.update(json.load(f))
        self.state.setdefault("bonds", {})
        self._pay_to = None
        # (key, message, signature) already verified this run, valid or not: a log only grows, and
        # verifying every record again each round (pure-Python curve arithmetic, milliseconds a
        # record) kept the watcher busy for longer than its interval once the log was long
        self._checked = set()

    def save(self):
        # written only when something in it changed: the index holds weeks of records, and
        # rewriting and fsyncing it every round cost more than the round itself
        if not self.__dict__.get("_dirty", True):
            return
        tmp = self.state_path + ".tmp"
        with open(tmp, "w") as f:
            json.dump(self.state, f, sort_keys=True)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.state_path)
        self._dirty = False

    def pay_to_script(self):
        if self._pay_to is None:
            addr = self.cfg.get("pay_to") or self.node.getnewaddress("", "bech32")
            self._pay_to = self.node.getaddressinfo(addr)["scriptPubKey"]
        return self._pay_to

    def read(self, oracle):
        """Index every record the oracle's sources hold; return the feeds with
        two prices."""
        key = bytes.fromhex(oracle["key"])
        seen = self.state.setdefault("seen", {}).setdefault(oracle["key"], {})
        checked = self.__dict__.setdefault("_checked", set())
        if len(checked) > MAX_CHECKED:
            checked.clear()
        timeout = getattr(self, "timeout", DEFAULT_TIMEOUT)
        for src in oracle["logs"]:
            try:
                recs = fetch(src, timeout)
            except Exception as e:                       # noqa: BLE001 - reported
                say(f"{oracle.get('name', oracle['key'][:12])}: cannot read {src}: {type(e).__name__}: {e}")
                continue
            for d in recs:
                ck = (oracle["key"], d.get("message"), d.get("signature"))
                if ck in checked:
                    continue
                checked.add(ck)
                if indexed(seen, d):
                    continue        # verified by an earlier run: its index kept it
                got = signed_by(key, d)
                if got is None:
                    continue
                feed, price, rec = got
                if str(price) not in seen.setdefault(feed, {}):
                    seen[feed][str(price)] = rec
                    self._dirty = True
        cutoff = time.time() - self.retain
        for feed in [f for f, ps in seen.items() if all(r["time"] < cutoff for r in ps.values())]:
            del seen[feed]
            self._dirty = True
        return {f: ps for f, ps in seen.items() if len(ps) >= 2}

    def _bond_live_atoms(self, bond):
        node = getattr(self, "node", None)
        if node is None:
            return 0
        cfg = getattr(self, "cfg", {})
        feerate = int(cfg.get("feerate", B.DEFAULT_FEERATE_RFA_PER_KVB))
        try:
            return sum(c["amount"] for c in B.coins(node, bond, feerate_kvb=feerate,
                                                    warn=lambda *_: None))
        except Exception:                            # noqa: BLE001
            return 0

    def bonds(self, oracle):
        """Verified bond declarations for `oracle`, merged with and persisted in
        local state so an oracle cannot hide a previously advertised bond by
        serving an empty or broken `bond_log` when a conflict appears.

        Operator-pinned `bonds` in the config are always preserved and never
        count against `MAX_BONDS_PER_ORACLE`. Unpinned declarations keep up to
        `MAX_BONDS_PER_ORACLE` entries, preferring funded bonds by total live
        atoms descending (and earlier-seen funded bonds on ties so minimum-atom
        spam cannot evict an existing bond), then newest unfunded declarations."""
        name = oracle.get("name", oracle["key"][:12])
        key = bytes.fromhex(oracle["key"])

        pinned = []
        for spec in oracle.get("bonds", []):
            try:
                b = _bond_from_spec(key, spec)
                if not any(b.same(x) for x in pinned):
                    pinned.append(b)
            except B.BondError as e:
                say(f"{name}: invalid pinned bond: {e}")

        stored = self.state.setdefault("bonds", {}).setdefault(oracle["key"], [])
        prev_tuples = []
        discovered = []
        first_seen = {}
        had_invalid_stored = False
        for d in stored:
            try:
                b = B.Bond.from_record(d)
            except B.BondError:
                had_invalid_stored = True
                continue
            if b.key != key:
                had_invalid_stored = True
                continue
            bt = (b.key, b.asset, b.notice)
            prev_tuples.append(bt)
            if not any(b.same(x) for x in pinned) and bt not in first_seen:
                first_seen[bt] = len(first_seen)
                discovered.append(b)

        bond_log = oracle.get("bond_log")
        if bond_log:
            try:
                recs = fetch(bond_log, getattr(self, "timeout", DEFAULT_TIMEOUT),
                             max_bytes=BOND_LOG_MAX_BYTES, tail=False)
            except Exception as e:                   # noqa: BLE001 - reported
                say(f"{name}: cannot read {bond_log}: {type(e).__name__}: {e}")
                recs = []
            for b in B.declared(recs, key, strict=False):
                if any(b.same(x) for x in pinned):
                    continue
                bt = (b.key, b.asset, b.notice)
                if bt not in first_seen:
                    first_seen[bt] = len(first_seen)
                # Move newly seen or re-advertised declarations to the end for unfunded recency,
                # while keeping `first_seen[bt]` fixed so earlier funded bonds retain priority.
                discovered = [x for x in discovered if not b.same(x)]
                discovered.append(b)

        if len(discovered) > MAX_BONDS_PER_ORACLE:
            atoms = {i: self._bond_live_atoms(b) for i, b in enumerate(discovered)}

            def rank(i):
                a = atoms[i]
                bt = (discovered[i].key, discovered[i].asset, discovered[i].notice)
                if a > 0:
                    return (1, a, -first_seen[bt])
                return (0, 0, i)

            keep_idx = set(sorted(range(len(discovered)), key=rank)[-MAX_BONDS_PER_ORACLE:])
            dropped = len(discovered) - len(keep_idx)
            discovered = [b for i, b in enumerate(discovered) if i in keep_idx]
            say(f"{name}: warning: {dropped} unpinned bond declaration(s) dropped "
                f"(cap {MAX_BONDS_PER_ORACLE})")

        new_tuples = [(b.key, b.asset, b.notice) for b in discovered]
        if had_invalid_stored or new_tuples != prev_tuples:
            stored[:] = [b.declaration() for b in discovered]
            self._dirty = True
        return pinned + discovered

    def round(self):
        slashed = []
        genesis = None
        cfg = getattr(self, "cfg", {})
        feerate = int(cfg.get("feerate", B.DEFAULT_FEERATE_RFA_PER_KVB))
        for oracle in cfg.get("oracles", []):
            name = oracle.get("name", str(oracle.get("key", "?"))[:12])
            try:
                key = bytes.fromhex(oracle["key"])
                conflicts = self.read(oracle)
                if not conflicts:
                    self.bonds(oracle)
                    continue
                feed, prices = sorted(conflicts.items())[0]
                r1, r2 = [prices[p] for p in sorted(prices, key=int)[:2]]
                why = B.conflict(key, r1, r2)
                if why is not None:          # cannot happen for records indexed above
                    raise B.BondError(f"{name}: the pair is not a conflict ({why})")
                entry = {"oracle": oracle["key"], "feed": feed, "records": [r1, r2]}
                if entry not in self.state.setdefault("conflicts", []):
                    self.state["conflicts"].append(entry)
                    self._dirty = True
                    say(f"{name}: CONFLICT, two prices for one pair and time: {sorted(prices, key=int)[:2]}")
                bonds = self.bonds(oracle)
                if not bonds:
                    say(f"{name}: conflict recorded, but no bond declaration is known")
                    continue
                if genesis is None:
                    genesis = self.node.call("getblockhash", 0, wallet=False)
                for bond in bonds:
                    try:
                        cs = B.coins(self.node, bond, feerate_kvb=feerate,
                                     warn=lambda m, name=name: say(f"{name}: {m}"))
                    except Exception as e:           # noqa: BLE001 - reported
                        say(f"{name}: cannot scan coins for bond {bond.asset[:16]}…: {type(e).__name__}: {e}")
                        continue
                    for c in sorted(cs, key=lambda x: (-x["amount"], x["txid"], x["vout"])):
                        op = f"{c['txid']}:{c['vout']}"
                        if op in self.state.setdefault("slashed", {}):
                            continue
                        try:
                            s = B.compose_slash(self.node, bond, c, self.pay_to_script(),
                                                cfg.get("fee_asset"), feerate)
                            s.finish(B.find_seqc(cfg.get("seqc")), genesis, B.slash_path(r1, r2))
                            txid = self.node.sendrawtransaction(s.sign(self.node))
                        except Exception as e:       # noqa: BLE001 - reported
                            say(f"{name}: cannot slash {op}: {type(e).__name__}: {e}")
                            continue
                        self.state["slashed"][op] = txid
                        self._dirty = True
                        slashed.append({"oracle": oracle["key"], "coin": op, "txid": txid,
                                        "burned": s.tx.vout[0].amount, "to_presenter": s.tx.vout[1].amount,
                                        "fee": list(s.fee)})
                        say(f"{name}: slashed {op} in {txid}: {s.tx.vout[0].amount} burned, "
                            f"{s.tx.vout[1].amount} to the presenter")
            except Exception as e:                   # noqa: BLE001 - reported
                say(f"{name}: round failed: {type(e).__name__}: {e}")
        self.save()
        return slashed

    def run_forever(self):
        interval = float(self.cfg.get("interval", 60))
        while True:
            try:
                self.round()
            except Exception as e:                       # noqa: BLE001 - reported
                say(f"round failed: {type(e).__name__}: {e}")
            time.sleep(interval)
