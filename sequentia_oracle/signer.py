# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license.
"""The signer: holds the oracle key, reads a price feed, writes attestations.

It serves nothing. Each round it prices every configured market from one
snapshot of the feed, signs each new price once in every configured format,
and appends the records to append-only logs. A separate web process (Pignus's
`pignus-oracle` in its external-signer mode, or any other) publishes those
logs and never sees the key.

What it will not sign is most of this file: a price nobody observed (a feed
that answers with the same board for `flat_rounds` rounds, or a snapshot older
than the source allows), a price that jumped further than `max_jump` until it
has held for `jump_rounds` rounds, a market whose assets lack a decimal count,
and the same observation twice.
"""

import fcntl
import hashlib
import json
import math
import os
import stat
import sys
import time

from . import attestation as A
from . import bond as B
from . import feed as F

# Every top-level key a signer config may have. Anything else is refused: a
# setting that goes nowhere is one the operator believes is protecting them.
CONFIG_KEYS = ("keyfile", "log_v1", "log_v2", "status", "state", "interval", "formats",
               "markets", "assets", "precisions", "symbols", "precision",
               "max_jump", "jump_rounds", "flat_rounds", "source", "beacon", "bond")

# What a `beacon` section takes (doc/runbook.md, "The beacon").
BEACON_KEYS = ("log", "rotate_every", "request")

# What a `bond` section takes (doc/runbook.md, "The bond").
BOND_KEYS = ("asset", "notice", "log")

SOURCE_KEYS = {
    "static": {"type", "prices"},
    "http": {"type", "url", "timeout", "field", "feed_max_age", "max_age",
             "insecure"},
    "http_bulk": {"type", "url", "timeout", "field", "max_age",
                  "feed_max_age", "insecure"},
}

# How much of an existing log is read back at start to learn the last price
# signed for each market.
TAIL_BYTES = 512 * 1024


class ConfigError(SystemExit):
    pass


def say(msg):
    print(f"sequentia-oracle-signer: {msg}", file=sys.stderr, flush=True)


# ------------------------------------------------------------------ the key

def read_key(path):
    """The secret key from a file, its mode and contents checked on every read."""
    mode = stat.S_IMODE(os.stat(path).st_mode)
    if mode & 0o077:
        raise ConfigError(
            f"{path} is mode {mode:04o}: the oracle key is readable by other "
            f"users. chmod 600 it and, since it may already have leaked, "
            f"consider rotating to a new key")
    with open(path) as f:
        raw = f.read().strip()
    try:
        return A.check_secret(bytes.fromhex(raw))
    except ValueError as e:
        raise ConfigError(
            f"{path} does not hold a usable key ({e}). Restore the backup of "
            f"the key this oracle's attestations are trusted under; a new key "
            f"signs for nothing that pins the old one.") from None


def make_key(path):
    sec = os.urandom(32)
    while True:
        try:
            A.check_secret(sec)
            break
        except ValueError:
            sec = os.urandom(32)
    d = os.path.dirname(path)
    if d:
        os.makedirs(d, mode=0o700, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(sec.hex() + "\n")
    say(f"CREATED a new key at {path}; back it up now. Every contract that "
        f"pins it can only ever be settled by this file.")
    return sec


# --------------------------------------------------------------- the config

def load_config(path):
    with open(path) as f:
        cfg = json.load(f)
    odd = sorted(k for k in cfg if k not in CONFIG_KEYS and not k.startswith("_"))
    if odd:
        raise ConfigError(f"{path}: unknown setting(s) {', '.join(odd)}. A signer "
                          f"config takes: {', '.join(CONFIG_KEYS)}")
    for k in ("keyfile", "markets", "source"):
        if k not in cfg:
            raise ConfigError(f"{path}: `{k}` is required")
    return cfg


def build_source(cfg):
    s = cfg.get("source", {})
    kind = s.get("type", "static")
    known = SOURCE_KEYS.get(kind)
    if known is None:
        raise ConfigError(f"unknown price source type: {kind!r}")
    odd = sorted(k for k in s if k not in known and not k.startswith("_"))
    if odd:
        raise ConfigError(f"the {kind!r} price source does not understand "
                          f"{', '.join(odd)}. It takes: {', '.join(sorted(known))}")
    if kind == "static":
        return F.StaticPriceSource(s.get("prices", {}))
    try:
        F.check_feed_url(s["url"], insecure=bool(s.get("insecure", False)))
    except SystemExit as e:
        raise ConfigError(str(e)) from None
    if kind == "http":
        return F.HttpPriceSource(s["url"], timeout=float(s.get("timeout", 5)),
                                 field=s.get("field", "price"),
                                 feed_max_age=float(s.get("feed_max_age", 0)),
                                 max_age=float(s.get("max_age", 0)))
    return F.BulkHttpPriceSource(s["url"], timeout=float(s.get("timeout", 8)),
                                 field=s.get("field", "price"),
                                 max_age=float(s.get("max_age", 300)),
                                 feed_max_age=float(s.get("feed_max_age", 0)))


def canonical(market):
    return "/".join(p.strip().upper() for p in str(market).split("/"))


def asset_ref(spec, symbol):
    """What a format-2 message names an asset by: a Sequentia asset id in the
    order a script reads it, or a unit id for "unit:BTC" or "unit:USD"."""
    spec = str(spec)
    if spec.startswith("unit:"):
        return A.unit_id(spec[len("unit:"):])
    try:
        return A.asset_from_display(spec)
    except ValueError:
        raise ConfigError(f"assets.{symbol} is {spec!r}: give an asset id as the "
                          f"node prints it (64 hex characters), or unit:BTC or "
                          f"unit:USD") from None


# --------------------------------------------------------------------- logs

def append_line(path, line):
    """Append one record and make it durable before it counts as signed: an
    attestation published but not on record is what the log exists to rule
    out, so a log that cannot be written is an outage."""
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)
    try:
        os.write(fd, (line + "\n").encode())
        os.fsync(fd)
    finally:
        os.close(fd)


def read_tail(path):
    """The records at the end of a log, oldest first."""
    try:
        size = os.path.getsize(path)
    except OSError:
        return []
    out = []
    with open(path, "rb") as f:
        if size > TAIL_BYTES:
            f.seek(size - TAIL_BYTES)
            f.readline()
        for line in f:
            try:
                d = json.loads(line)
            except (ValueError, UnicodeDecodeError):
                continue
            if isinstance(d, dict):
                out.append(d)
    return out


HEAD_BYTES = 4096


def _log_checkpoint(path):
    """(size, sha256_of_head) of an append-only log, or (0, '') when absent."""
    try:
        size = os.path.getsize(path)
        if size <= 0:
            return 0, ""
        with open(path, "rb") as f:
            head = f.read(min(HEAD_BYTES, size))
        return size, hashlib.sha256(head).hexdigest()
    except OSError:
        return 0, ""


def _is_plain_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def _resume_offset(path, meta):
    """Byte offset to resume scanning `path` from when `meta` matches its
    prefix, else 0 so a truncated or replaced log is rescanned completely."""
    if not isinstance(meta, dict):
        return 0
    raw_off = meta.get("offset", 0)
    want_head = meta.get("head", "")
    if not _is_plain_int(raw_off) or raw_off <= 0 or not isinstance(want_head, str) or not want_head:
        return 0
    saved = raw_off
    try:
        size = os.path.getsize(path)
        if size < saved:
            return 0
        with open(path, "rb") as f:
            head = f.read(min(HEAD_BYTES, saved))
            if hashlib.sha256(head).hexdigest() != want_head:
                return 0
            f.seek(saved - 1)
            if f.read(1) != b"\n":
                return 0
        return saved
    except OSError:
        return 0


def _stream_records(path, offset=0):
    """Yield every JSON object record in `path` from `offset` onward without
    buffering the whole file in memory."""
    try:
        with open(path, "rb") as f:
            if offset > 0:
                f.seek(offset)
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    d = json.loads(line)
                except (ValueError, UnicodeDecodeError):
                    continue
                if isinstance(d, dict):
                    yield d
    except OSError:
        return


def write_atomic(path, data):
    tmp = f"{path}.tmp.{os.getpid()}"
    with open(tmp, "w") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)


# ------------------------------------------------------------------- signer

class Signer:
    def __init__(self, cfg, create_key=False):
        self.cfg = cfg
        self.markets = [canonical(m) for m in cfg["markets"]]
        if len(set(self.markets)) != len(self.markets):
            raise ConfigError("a market is listed twice")
        self.formats = sorted({int(f) for f in cfg.get("formats", [1, 2])})
        if not self.formats or any(f not in (1, 2) for f in self.formats):
            raise ConfigError("`formats` lists 1, 2 or both")
        self.precision = int(cfg.get("precision", 5))
        if not 0 <= self.precision <= A.MAX_PRECISION:
            raise ConfigError(f"precision must be 0..{A.MAX_PRECISION}")
        self.price_scale = 10 ** self.precision
        self.precisions = {k.upper(): int(v) for k, v in cfg.get("precisions", {}).items()}
        need = sorted({s for m in self.markets for s in m.split("/")})
        missing = [s for s in need if s not in self.precisions]
        if missing:
            raise ConfigError(
                "precisions missing for " + ", ".join(missing) + ": every asset "
                "named in `markets` needs its decimal count, because a wrong one "
                "signs a price wrong by a power of ten and the signature over it "
                "is perfectly good.")
        self.refs = {}
        self._market_to_pair = {}
        self._pair_to_market = {}
        if 2 in self.formats:
            assets = {k.upper(): v for k, v in cfg.get("assets", {}).items()}
            missing = [s for s in need if s not in assets]
            if missing:
                raise ConfigError(
                    "assets missing for " + ", ".join(missing) + ": format 2 "
                    "names each side of a pair by its asset id (or unit:BTC, "
                    "unit:USD), so every asset in `markets` needs one.")
            self.refs = {s: asset_ref(assets[s], s) for s in need}
            pairs = {}
            for m in self.markets:
                b, q = m.split("/")
                if self.refs[b] == self.refs[q]:
                    raise ConfigError(f"{m}: both sides name the same asset")
                pair = (self.refs[b], self.refs[q])
                if pair in pairs:
                    raise ConfigError(
                        f"{pairs[pair]} and {m} name the same pair of assets: two "
                        f"markets of one pair would sign two prices for one pair "
                        f"and time whenever the feed prices them apart, and those "
                        f"two attestations slash this oracle's bond")
                pairs[pair] = m
                pk = (self.refs[b], self.refs[q], self.precision)
                self._market_to_pair[m] = pk
                self._pair_to_market[pk] = m
        self.aliases = {k.upper(): v for k, v in cfg.get("symbols", {}).items()}
        self.interval = float(cfg.get("interval", 60))
        static = (cfg.get("source") or {}).get("type") == "static"
        self.flat_rounds = int(cfg.get("flat_rounds", 0 if static else 30))
        self.max_jump = float(cfg.get("max_jump", 0.5))
        self.jump_rounds = max(1, int(cfg.get("jump_rounds", 3)))
        base = os.path.dirname(os.path.abspath(cfg["keyfile"]))
        self.log_v1 = cfg.get("log_v1") or os.path.join(base, "attestations.log")
        self.log_v2 = cfg.get("log_v2") or os.path.join(base, "attestations-v2.log")
        self.status_path = cfg.get("status") or os.path.join(base, "signer-status.json")
        default_state = (self.log_v2 if 2 in self.formats else self.log_v1) + ".state"
        self.state_path = cfg.get("state") or default_state
        self.source = build_source(cfg)

        keyfile = cfg["keyfile"]
        logs_exist = any(os.path.exists(p) and os.path.getsize(p) > 0
                         for p in (self.log_v1, self.log_v2, self.state_path))
        if os.path.exists(keyfile):
            self.sec = read_key(keyfile)
        elif create_key and not logs_exist:
            self.sec = make_key(keyfile)
        elif logs_exist:
            raise ConfigError(
                f"no oracle key at {keyfile}, but this signer has signed before "
                f"(its logs exist). Restore the backup of its key: a new key "
                f"signs for nothing that pins the old one. Only --create-key on "
                f"a fresh install makes one.")
        else:
            raise ConfigError(f"no oracle key at {keyfile}. Pass --create-key on "
                              f"a fresh install, or restore the backup.")
        self.key = A.xonly_pubkey(self.sec)
        self._lock_fd = None
        self.latest = {}            # market and (base, quote, precision) -> (ts, price)
        self.signed_beacon = {}     # market and (base, quote, precision) -> beacon bytes
        self._v2_records = {}       # (base, quote, precision) -> (ts, price, beacon)
        self._v1_records = {}       # (market, price_scale) -> (ts, price)
        self._flat = {}
        self._jump = {}
        self.errors = {}
        self.source_error = None
        self.frozen = False
        self.last_round = 0.0
        self.signed_at = {}
        self._restore()
        self.beacon_cfg = cfg.get("beacon")
        self.epochs = []
        if self.beacon_cfg is not None:
            self._open_beacon(base)
        self.bond = None
        self.bond_log = None
        if cfg.get("bond") is not None:
            self._open_bond()

    # ---------------------------------------------------------------- bond

    def _open_bond(self):
        b = self.cfg["bond"]
        if not isinstance(b, dict):
            raise ConfigError("`bond` is an object: asset, notice, log")
        odd = sorted(k for k in b if k not in BOND_KEYS and not k.startswith("_"))
        if odd:
            raise ConfigError(f"`bond` does not understand {', '.join(odd)}. It takes: "
                              f"{', '.join(BOND_KEYS)}")
        if 2 not in self.formats:
            raise ConfigError("a bond stands behind format-2 attestations; add 2 to `formats`")
        for k in ("asset", "notice"):
            if k not in b:
                raise ConfigError(f"bond.{k} is required")
        try:
            self.bond = B.Bond(self.key, str(b["asset"]), B.notice_sequence(int(b["notice"])))
        except (B.BondError, ValueError) as e:
            raise ConfigError(f"bond: {e}") from None
        if B.notice_seconds(self.bond.notice) < B.SHORT_NOTICE:
            say(f"bond notice is {B.notice_seconds(self.bond.notice)} seconds, under a week: a "
                f"watcher has that long to slash a conflict after notice is given")
        logdir = os.path.dirname(os.path.abspath(self.log_v2))
        self.bond_log = b.get("log") or os.path.join(logdir, "bond.log")

    def declare_bond(self):
        """Put the bond's terms on the bond log, unless they are the last
        declared: the log is where readers learn the bond's scripts."""
        if self.bond is None:
            return None
        try:
            have = B.declared(B.read_log(self.bond_log), self.key)
        except (B.BondError, ValueError, KeyError) as e:
            raise ConfigError(f"{self.bond_log} is not this key's bond log: {e}") from None
        if have and have[-1].same(self.bond):
            return None
        rec = self.bond.declaration()
        append_line(self.bond_log, json.dumps(rec, sort_keys=True, separators=(",", ":")))
        say(f"bond declared: {rec['asset']} with {rec['notice_seconds']}s notice at script "
            f"{rec['bonded']}")
        return rec

    def sign_bond(self, kind, outpoint, genesis, to_script=None):
        """One signature for one bond coin, on record before it is printed:
        a notice, or a withdrawal to `to_script`. The digest is built here
        from the outpoint, the chain and the destination; nothing handed over
        is signed as it is."""
        try:
            txid, vout = outpoint.split(":")
            if len(bytes.fromhex(txid)) != 32 or len(bytes.fromhex(genesis)) != 32:
                raise ValueError
            vout = int(vout)
            if to_script is not None:
                bytes.fromhex(to_script)
        except ValueError:
            raise ConfigError("give the coin as TXID:VOUT, the genesis hash as 64 hex "
                              "characters and the destination as a script in hex") from None
        if (kind == "withdraw") != (to_script is not None):
            raise ConfigError("a withdrawal names its destination script; a notice names none")
        if self.bond_log is None:
            raise ConfigError("no `bond` in the config: this signer has no bond log to "
                              "put the signature on")
        rec = B.sign_record(self.sec, kind, genesis.lower(), txid.lower(), vout,
                            to_script.lower() if to_script else None)
        append_line(self.bond_log, json.dumps(rec, sort_keys=True, separators=(",", ":")))
        return rec

    # -------------------------------------------------------------- beacon

    def _open_beacon(self, base):
        b = self.beacon_cfg
        if not isinstance(b, dict):
            raise ConfigError("`beacon` is an object: log, rotate_every, request")
        odd = sorted(k for k in b if k not in BEACON_KEYS and not k.startswith("_"))
        if odd:
            raise ConfigError(f"`beacon` does not understand {', '.join(odd)}. It "
                              f"takes: {', '.join(BEACON_KEYS)}")
        if 2 not in self.formats:
            raise ConfigError("a beacon is named by format-2 attestations; add 2 "
                              "to `formats` or remove `beacon`")
        logdir = os.path.dirname(os.path.abspath(self.log_v2))
        self.beacon_log = b.get("log") or os.path.join(logdir, "beacon.log")
        self.beacon_request = b.get("request") or os.path.join(logdir, "beacon-rotate.request")
        self.rotate_every = float(b.get("rotate_every", 3600))
        if self.rotate_every < 0:
            raise ConfigError("beacon.rotate_every is seconds, 0 for on demand only")
        records = read_tail(self.beacon_log) if os.path.exists(self.beacon_log) else []
        if os.path.exists(self.beacon_log) and os.path.getsize(self.beacon_log) > TAIL_BYTES:
            with open(self.beacon_log) as f:
                records = [json.loads(line) for line in f if line.strip()]
        try:
            self.epochs = A.beacon_epochs(self.key, records)
        except (ValueError, KeyError, TypeError) as e:
            raise ConfigError(
                f"{self.beacon_log} does not hold this key's beacon: {e}. It is "
                f"the record every rotation is replayed from; restore it from the "
                f"backup or from a publisher's copy, never edit it") from None
        if not self.epochs:
            used_beacon = (any(b != A.NO_BEACON for _, _, b in self._v2_records.values())
                           or any(str(d.get("beacon", "0" * 64)) != "0" * 64
                                  for d in read_tail(self.log_v2)))
            if used_beacon:
                raise ConfigError(
                    f"no beacon log at {self.beacon_log}, but this signer's "
                    f"format-2 log names a beacon. Restore the beacon log: a new "
                    f"epoch 0 would strand the beacon coins where they are")

    def _append_epoch(self, frm):
        """Start the next epoch: a fresh nonce, its program, and (after epoch
        0) this key's signature moving the beacon there from `frm`. Durable
        before anything is signed under it."""
        nonce = os.urandom(32)
        prog = A.beacon_program(self.key, nonce)
        sig = A.rotation_sign(self.sec, frm, prog, aux=os.urandom(32)) if frm else None
        now = int(time.time())
        append_line(self.beacon_log,
                    A.beacon_record(self.key, len(self.epochs), nonce, frm, sig, now))
        self.epochs.append({"epoch": len(self.epochs), "nonce": nonce, "program": prog,
                            "from": frm, "signature": sig, "time": now})
        if frm:
            say(f"beacon rotated to epoch {self.epochs[-1]['epoch']}, program "
                f"{prog.hex()}; signing under it from now")
        else:
            say(f"beacon epoch 0 at program {prog.hex()}: fund it before a "
                f"contract that checks freshness can use these attestations")

    @property
    def beacon(self):
        return self.epochs[-1]["program"] if self.epochs else A.NO_BEACON

    def maybe_rotate(self, now=None):
        """Rotate when the epoch is `rotate_every` old, or when a request file
        exists (whoever may write it may ask; the signer decides nothing else
        from it, and removes it once the rotation is on record)."""
        if not self.epochs:
            return False
        now = time.time() if now is None else now
        asked = os.path.exists(self.beacon_request)
        due = self.rotate_every and now - self.epochs[-1]["time"] >= self.rotate_every
        if not (asked or due):
            return False
        self._append_epoch(self.epochs[-1]["program"])
        if asked:
            try:
                os.unlink(self.beacon_request)
            except FileNotFoundError:
                pass
        return True

    def lock(self):
        """One signer per log, and one per key file. Two writing the same logs
        would sign two attestations for one observation, and each would be
        published; two signing with one key into two logs would sign two
        prices for one observation the first time their feeds disagree, which
        is the conflict that slashes the key's bond."""
        path = self.log_v2 + ".lock"
        self._lock_fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(self._lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise ConfigError(f"another signer holds {path}; refusing to sign "
                              f"the same logs twice") from None
        kpath = os.path.abspath(self.cfg["keyfile"]) + ".lock"
        self._key_lock_fd = os.open(kpath, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(self._key_lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise ConfigError(f"another signer holds {kpath}: it signs with this key "
                              f"into other logs. One key, one signer") from None

    def _pair_key(self, market):
        return self._market_to_pair.get(market)

    def _latest_of(self, market):
        pk = self._pair_key(market)
        by_pair = self.latest.get(pk) if pk is not None else None
        by_name = self.latest.get(market)
        if by_pair is not None and by_name is not None:
            return by_pair if by_pair[0] >= by_name[0] else by_name
        return by_pair if by_pair is not None else by_name

    def _beacon_of(self, market):
        pk = self._pair_key(market)
        if pk is not None and pk in self.signed_beacon:
            return self.signed_beacon[pk]
        return self.signed_beacon.get(market, self.beacon)

    def _apply_v2(self, pk, ts, price, beacon):
        prev = self._v2_records.get(pk)
        if prev is None or ts >= prev[0]:
            self._v2_records[pk] = (ts, price, beacon)
            self.latest[pk] = (ts, price)
            self.signed_beacon[pk] = beacon
            m = self._pair_to_market.get(pk)
            if m is not None:
                mprev = self.latest.get(m)
                if mprev is None or ts >= mprev[0]:
                    self.latest[m] = (ts, price)
                    self.signed_beacon[m] = beacon

    def _apply_v1(self, market, scale, ts, price):
        vk = (market, scale)
        prev = self._v1_records.get(vk)
        if prev is None or ts >= prev[0]:
            self._v1_records[vk] = (ts, price)
        if scale == self.price_scale and market in self.markets:
            mprev = self.latest.get(market)
            if mprev is None or ts > mprev[0]:
                self.latest[market] = (ts, price)

    def _save_state(self):
        v1_size, v1_head = _log_checkpoint(self.log_v1)
        v2_size, v2_head = _log_checkpoint(self.log_v2)
        payload = {
            "key": self.key.hex(),
            "pairs": {
                f"{b.hex()}:{q.hex()}:{prec}": {
                    "time": ts, "price": price, "beacon": beacon.hex(),
                }
                for (b, q, prec), (ts, price, beacon) in sorted(
                    self._v2_records.items(), key=lambda x: (x[0][0].hex(), x[0][1].hex(), x[0][2]))
            },
            "v1": {
                f"{m}:{scale}": {"time": ts, "price": price}
                for (m, scale), (ts, price) in sorted(self._v1_records.items())
            },
            "v1_log": {"offset": v1_size, "head": v1_head},
            "v2_log": {"offset": v2_size, "head": v2_head},
        }
        write_atomic(self.state_path, json.dumps(payload, sort_keys=True) + "\n")

    def _load_state_file(self):
        """Parse and validate `self.state_path`. Returns `(v1_entries, v2_entries,
        off_v1, off_v2)`, or `((), (), 0, 0)` after logging a warning when the
        state file is corrupt or malformed so startup falls back to a full log
        rescan."""
        if not os.path.exists(self.state_path):
            return (), (), 0, 0
        try:
            with open(self.state_path, encoding="utf-8") as f:
                st = json.load(f)
            if not isinstance(st, dict):
                raise ValueError("root value is not a JSON object")
            key_s = st.get("key")
            if not isinstance(key_s, str):
                raise ValueError("`key` is not a string")
            if key_s.lower() != self.key.hex():
                return (), (), 0, 0
            raw_v1 = st.get("v1", {})
            raw_pairs = st.get("pairs", {})
            if not isinstance(raw_v1, dict) or not isinstance(raw_pairs, dict):
                raise ValueError("`v1` and `pairs` must be objects")
            for meta_name in ("v1_log", "v2_log"):
                meta = st.get(meta_name)
                if meta is not None:
                    if not isinstance(meta, dict):
                        raise ValueError(f"`{meta_name}` is not an object")
                    if not _is_plain_int(meta.get("offset", 0)) or meta.get("offset", 0) < 0:
                        raise ValueError(f"`{meta_name}.offset` is not a non-negative integer")
                    if not isinstance(meta.get("head", ""), str):
                        raise ValueError(f"`{meta_name}.head` is not a string")
            v1_entries = []
            for k, rec in raw_v1.items():
                if not isinstance(k, str) or ":" not in k or not isinstance(rec, dict):
                    raise ValueError("malformed `v1` entry")
                m, scale_s = k.rsplit(":", 1)
                scale = int(scale_s)
                ts, price = rec.get("time"), rec.get("price")
                if (not canonical(m) or scale <= 0
                        or not _is_plain_int(ts) or ts <= 0
                        or not _is_plain_int(price) or price <= 0):
                    raise ValueError("invalid `v1` entry values")
                v1_entries.append((canonical(m), scale, ts, price))
            v2_entries = []
            for k, rec in raw_pairs.items():
                if not isinstance(k, str) or k.count(":") != 2 or not isinstance(rec, dict):
                    raise ValueError("malformed `pairs` entry")
                b_hex, q_hex, p_s = k.split(":")
                b, q = bytes.fromhex(b_hex), bytes.fromhex(q_hex)
                prec = int(p_s)
                ts, price = rec.get("time"), rec.get("price")
                beacon_s = rec.get("beacon", "00" * 32)
                if (len(b) != 32 or len(q) != 32 or not (0 <= prec <= A.MAX_PRECISION)
                        or not _is_plain_int(ts) or not (0 < ts <= 0xFFFFFFFF)
                        or not _is_plain_int(price) or not (0 < price < (1 << 63))
                        or not isinstance(beacon_s, str)):
                    raise ValueError("invalid `pairs` entry values")
                beacon = bytes.fromhex(beacon_s)
                if len(beacon) != 32:
                    raise ValueError("`beacon` is not 32 bytes")
                v2_entries.append(((b, q, prec), ts, price, beacon))
            off_v1 = _resume_offset(self.log_v1, st.get("v1_log"))
            off_v2 = _resume_offset(self.log_v2, st.get("v2_log"))
            return v1_entries, v2_entries, off_v1, off_v2
        except (OSError, ValueError, TypeError, KeyError, AttributeError) as e:
            say(f"warning: ignoring corrupt state file {self.state_path} ({e}); rescanning logs")
            return (), (), 0, 0

    def _restore(self):
        """Restore the last signed `(time, price, beacon)` for every format-2
        `(base, quote, precision)` tuple and format-1 `(market, price_scale)`
        from the compact state file and full append-only logs, without losing
        quiet or renamed markets past `TAIL_BYTES`."""
        v1_entries, v2_entries, off_v1, off_v2 = self._load_state_file()
        for m, scale, ts, price in v1_entries:
            self._apply_v1(m, scale, ts, price)
        for pk, ts, price, beacon in v2_entries:
            self._apply_v2(pk, ts, price, beacon)

        for d in _stream_records(self.log_v1, off_v1):
            try:
                m = canonical(d.get("market", ""))
                scale = int(d["price_scale"]) if "price_scale" in d else self.price_scale
                if m and "price" in d and "timestamp" in d:
                    self._apply_v1(m, scale, int(d["timestamp"]), int(d["price"]))
            except (KeyError, ValueError, TypeError):
                continue

        for d in _stream_records(self.log_v2, off_v2):
            try:
                if "message" in d:
                    att = A.AttestationV2.from_dict(d)
                    if att.key != self.key:
                        continue
                    self._apply_v2((att.base, att.quote, att.precision), att.time, att.price, att.beacon)
                elif str(d.get("key", "")).lower() == self.key.hex() and "price" in d and "time" in d:
                    prec = int(d.get("precision", self.precision))
                    beacon = bytes.fromhex(str(d.get("beacon") or "00" * 32))
                    if "base" in d and "quote" in d:
                        b, q = bytes.fromhex(d["base"]), bytes.fromhex(d["quote"])
                        if len(b) == 32 and len(q) == 32:
                            self._apply_v2((b, q, prec), int(d["time"]), int(d["price"]), beacon)
                    else:
                        m = canonical(d.get("market", ""))
                        pk = self._market_to_pair.get(m)
                        if pk is not None and prec == self.precision:
                            self._apply_v2(pk, int(d["time"]), int(d["price"]), beacon)
            except (KeyError, ValueError, TypeError):
                continue

    # -------------------------------------------------------------- signing

    def sign_one(self, market, ts, price):
        """Both records for one observation: (format-1 dict or None,
        AttestationV2 or None)."""
        v1 = v2 = None
        if 1 in self.formats:
            v1 = A.v1_sign(self.sec, market, ts, price, self.price_scale,
                           aux=os.urandom(32))
        if 2 in self.formats:
            b, q = market.split("/")
            v2 = A.AttestationV2(self.key, self.refs[b], self.refs[q], price,
                                 self.precision, ts, self.beacon).sign(self.sec, aux=os.urandom(32))
        return v1, v2

    def tick(self):
        if self.beacon_cfg is not None:
            if not self.epochs:
                self._append_epoch(None)
            else:
                self.maybe_rotate()
        try:
            self.source.refresh()
            source_error = None
        except Exception as e:                     # noqa: BLE001 - reported
            source_error = f"{type(e).__name__}: {e}"
        prices, errors = {}, {}
        for m in self.markets:
            try:
                prices[m] = self.source.price_for(m, self.precisions, self.price_scale,
                                                  self.aliases)
            except Exception as e:                 # noqa: BLE001 - reported
                errors[m] = f"{type(e).__name__}: {e}"
        frozen = False
        if self.flat_rounds:
            # Judged across the whole board: one market may sit still, every
            # market holding the same number for `flat_rounds` is a feed that
            # stopped, whatever its status code says.
            for m, p in prices.items():
                last, n = self._flat.get(m, (None, 0))
                self._flat[m] = (p, n + 1 if p == last else 1)
            frozen = bool(prices) and all(self._flat[m][1] >= self.flat_rounds
                                          for m in prices)
        now = time.time()
        has_observed = hasattr(self.source, "observed_at")
        per_market_obs = (isinstance(self.source, F.HttpPriceSource)
                          and "observed_at" not in self.source.__dict__)
        shared_observed = (self.source.observed_at()
                           if (has_observed and not per_market_obs) else None)

        def resolve_ts(market):
            if not has_observed:
                t = int(now)
            else:
                obs = (self.source.observed_at(market, self.aliases)
                       if per_market_obs else shared_observed)
                if (obs is None or isinstance(obs, bool)
                        or not isinstance(obs, (int, float))
                        or not math.isfinite(float(obs)) or float(obs) <= 0):
                    raise RuntimeError("the price source reported no valid observation timestamp")
                if float(obs) > now + F.CLOCK_TOLERANCE:
                    raise RuntimeError(
                        f"the feed's timestamp ({int(float(obs))}) is "
                        f"{int(float(obs) - now)}s ahead of local clock "
                        f"(tolerance {int(F.CLOCK_TOLERANCE)}s); refusing a future timestamp")
                t = int(float(obs))
            if not (0 < t <= 0xFFFFFFFF):
                raise RuntimeError(f"timestamp {t} is outside 32-bit range")
            return t

        signed = 0
        state_dirty = False
        v2_append_failed = False
        for m in self.markets:
            if m in errors:
                continue
            try:
                if frozen:
                    raise RuntimeError(
                        f"the feed has returned the same price for every market "
                        f"for {self.flat_rounds} rounds; a price nobody observed "
                        f"is not signed")
                ts = resolve_ts(m)
                price = prices[m]
                self._jump_guard(m, price)
                prev = self._latest_of(m)
                prev_beacon = self._beacon_of(m)
                again = False
                if prev == (ts, price):
                    if prev_beacon == self.beacon:
                        continue       # this observation is already signed
                    # Signed, but under the beacon just rotated away: the same
                    # observation again in format 2 only, so the newest record
                    # names a beacon a contract can still point at.
                    again = True
                if prev is not None and prev[0] > ts:
                    raise RuntimeError(
                        f"the feed's time went backwards ({ts} after "
                        f"{prev[0]}); not signing a price older than "
                        f"one already published")
                if prev is not None and prev[0] == ts and prev[1] != price:
                    raise RuntimeError(
                        f"already signed {m} at time {ts} at price "
                        f"{prev[1]}; the feed now says {price} for the "
                        f"same time. Two prices for one pair and time are a "
                        f"conflict that slashes this oracle's bond, so the second "
                        f"is not signed")
                v1, v2 = self.sign_one(m, ts, price)
                if again:
                    v1 = None
                pk = self._pair_key(m)
                if v2 is not None:
                    # Record the format-2 signature in memory BEFORE writing
                    # `log_v2`: holding an unwritten observation in memory is
                    # fail-safe, whereas if `append_line` writes bytes to disk
                    # and then raises (e.g. `fsync` failure), `_v2_records` and
                    # `latest` already carry it, and `v2_append_failed` skips
                    # advancing `.state` past the partial round so a restart
                    # rescans from the last clean offset.
                    if pk is not None:
                        self._apply_v2(pk, ts, price, self.beacon)
                    self.latest[m] = (ts, price)
                    self.signed_beacon[m] = self.beacon
                    self.signed_at[m] = time.time()
                    self._jump.pop(pk, None)
                    self._jump.pop(m, None)
                    state_dirty = True
                    try:
                        append_line(self.log_v2, v2.to_json(market=m))
                    except Exception:
                        v2_append_failed = True
                        raise
                if v1 is not None:
                    if v2 is None:
                        self._apply_v1(m, self.price_scale, ts, price)
                        self.latest[m] = (ts, price)
                        self.signed_beacon[m] = self.beacon
                        self.signed_at[m] = time.time()
                        self._jump.pop(m, None)
                        state_dirty = True
                    append_line(self.log_v1, A.v1_line(v1))
                    if v2 is not None:
                        self._apply_v1(m, self.price_scale, ts, price)
                        state_dirty = True
                signed += 1
            except Exception as e:                 # noqa: BLE001 - reported
                errors[m] = f"{type(e).__name__}: {e}"
        if state_dirty and not v2_append_failed:
            try:
                self._save_state()
            except OSError as e:
                say(f"warning: cannot write {self.state_path}: {e}")
        self._report(errors, source_error, frozen)
        self.last_round = time.time()
        self.write_status()
        return signed

    def _jump_guard(self, market, price):
        if not self.max_jump:
            return
        jkey = self._pair_key(market) or market
        prev = self._latest_of(market)
        ref = prev[1] if prev is not None else 0
        if ref <= 0 or abs(price - ref) <= self.max_jump * ref:
            self._jump.pop(jkey, None)
            self._jump.pop(market, None)
            return
        anchor, n = self._jump.get(jkey, self._jump.get(market, (None, 0)))
        if anchor is not None and abs(price - anchor) <= self.max_jump * max(anchor, 1):
            n += 1
        else:
            anchor, n = price, 1
        self._jump[jkey] = (anchor, n)
        if jkey != market:
            self._jump[market] = (anchor, n)
        if n < self.jump_rounds:
            raise RuntimeError(
                f"the price moved from {ref} to {price} "
                f"({100.0 * (price - ref) / ref:+.0f}%), further than max_jump "
                f"allows in one step; held {n} of {self.jump_rounds} rounds "
                f"before it is believed. A feed that changed units looks exactly "
                f"like this")
        self._jump.pop(jkey, None)
        self._jump.pop(market, None)

    def _report(self, errors, source_error, frozen):
        """Print each transition once, so the journal says when signing stops."""
        for m, e in errors.items():
            if self.errors.get(m) != e:
                say(f"{m}: not signing -- {e}")
        for m in self.errors:
            if m not in errors:
                say(f"{m}: signing again")
        if source_error != self.source_error:
            say(f"feed: {source_error or 'answering again'}")
        if frozen != self.frozen:
            say("the feed is frozen; signing has stopped" if frozen
                else "the feed is moving again")
        self.errors, self.source_error, self.frozen = errors, source_error, frozen

    def status(self):
        skew = getattr(self.source, "clock_skew", None)
        return {
            "key": self.key.hex(),
            "formats": self.formats,
            "precision": self.precision,
            "interval": self.interval,
            "last_round": int(self.last_round),
            "source_error": self.source_error,
            "frozen": self.frozen,
            "clock_skew": None if skew is None else round(skew, 1),
            "markets": {m: {"time": self.latest.get(m, (None, None))[0],
                            "price": self.latest.get(m, (None, None))[1],
                            "error": self.errors.get(m)}
                        for m in self.markets},
            "logs": {"v1": self.log_v1 if 1 in self.formats else None,
                     "v2": self.log_v2 if 2 in self.formats else None,
                     "beacon": self.beacon_log if self.epochs else None},
            "beacon": None if not self.epochs else {
                "epoch": self.epochs[-1]["epoch"],
                "program": self.epochs[-1]["program"].hex(),
                "since": self.epochs[-1]["time"],
                "rotate_every": self.rotate_every},
            "bond": None if self.bond is None else {
                "asset": self.bond.asset, "notice": "%08x" % self.bond.notice,
                "notice_seconds": B.notice_seconds(self.bond.notice),
                "template": B.TEMPLATE_HASH, "bonded": self.bond.spk(B.BONDED),
                "noticed": self.bond.spk(B.NOTICED), "log": self.bond_log},
        }

    def write_status(self):
        """What the web process reports at /healthz, without asking this one."""
        write_atomic(self.status_path, json.dumps(self.status(), sort_keys=True) + "\n")

    def run_forever(self):
        """Sign every `interval` seconds. Five failed rounds in a row exit the
        process for the supervisor to restart, because a signer that quietly
        stopped leaves its last price looking current."""
        failures = 0
        while True:
            started = time.time()
            try:
                self.tick()
                failures = 0
            except Exception as e:                 # noqa: BLE001
                failures += 1
                say(f"signing round failed ({failures}): {type(e).__name__}: {e}")
                if failures >= 5:
                    say("five rounds in a row failed; exiting so the supervisor "
                        "restarts a clean process")
                    sys.exit(1)
            time.sleep(max(1.0, self.interval - (time.time() - started)))


def precision_of_scale(scale):
    """10^p for a price scale, or ValueError: format 2 writes the scale as a
    power of ten, so a format-1 scale of any other number has no format-2 twin."""
    p = round(math.log10(scale)) if scale > 0 else -1
    if p < 0 or 10 ** p != scale:
        raise ValueError(f"price scale {scale} is not a power of ten")
    return p
