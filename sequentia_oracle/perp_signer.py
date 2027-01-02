# Copyright (c) 2027 The Sequentia developers
# Distributed under the MIT software license.
"""The format-3 signer: one root over all 25 perpetual markets and one
QuorumStepCert vote per UTC minute, under a staggered pool of beacon coins.

It holds the oracle key, serves nothing and talks to no node. Each tick it

    1. reads what confirmed on chain from the beacon event file,
    2. starts the rotation of one overdue beacon batch,
    3. reads the source, and for a minute it has not signed yet advances every
       market, signs the root and the vote, and publishes both as one line.

Two roots at one time or sequence, or two votes for one minute, burn 95% of the
signer's bond. So everything a tick signs is in the state file before any of it
is in a log (`Journal`), and a restart publishes those same bytes rather than
signing again. See doc/runbook.md, "The format-3 signer".
"""

import contextlib
import copy
import fcntl
import json
import os
import signal
import stat
import sys
import threading
import time
from dataclasses import dataclass, field
from fractions import Fraction

from . import attestation as A
from . import feed as F2
from . import signer as S
from . import watcher as W
from .perp_beacon_pool import (ACTIVE, BATCHES, LEASED, ROTATING, SPENT, TAU_ROT, BeaconCoin,
                               BeaconPool, Lease, PoolExhausted, check_outpoint, check_program)
from .perp_catalog import CATALOG, CRYPTO_24_7, descriptors
from .perp_coordinator import DEFAULT_MAX_DEVIATION_BPS, EquivocationDetector, QuorumCoordinator
from .perp_feed import PRICE_FLOOR, MarketState, Sigma, futures_index, mark_price
from .perp_format3 import (FEED_HALTED, SESSION_OPEN, AttestationV3, MarketLeaf, MarketTree,
                           check_bytes, check_int, verify_proof)
from .perp_quorum import (COMMITTEE_SIZE, Anchor, Checkpoint, CheckpointProposal, QuorumStepCert,
                          check_step, committee_digest)

ConfigError = S.ConfigError

CONFIG_KEYS = ("keyfile", "committee", "chain_id", "epoch", "seq_asset", "log", "beacon_log",
               "state", "source", "certs", "peers", "leader_timeout", "max_deviation_bps",
               "beacon", "poll", "max_age", "timeout")
SOURCE_KEYS = {"static": {"type", "markets"},
               "file": {"type", "path"},
               "http": {"type", "url", "insecure"}}
BEACON_KEYS = ("coins", "events", "start", "batches", "tau_rot")
MARKET_KEYS = frozenset(("open", "halted", "price", "futures", "open_seconds", "cycle",
                         "premium_e8", "samples", "split", "dividend", "delisted"))
MARKET_IDS = tuple(m.market_id for m in CATALOG)
SNAPSHOT_MAX_BYTES = 1024 * 1024
CERTS_TAIL_BYTES = 256 * 1024
PEERS_TAIL_BYTES = 512 * 1024
EVENTS_MAX_BYTES = 1024 * 1024
KEEP_SPENT = 1024
CLOCK_TOLERANCE = 5
LEADER_TIMEOUT = 15
MAX_FAILURES = 5


class RoundRefused(ValueError):
    """Nothing is signed for this minute, and why."""


class JournalError(ConfigError):
    """The state and the logs disagree. Only an operator can say which is right."""


def say(msg):
    print(f"sequentia-oracle-perp-signer: {msg}", file=sys.stderr, flush=True)


def load_json_config(path, keys, required):
    with open(path) as f:
        try:
            cfg = json.load(f)
        except ValueError as e:
            raise ConfigError(f"{path} is not JSON: {e}") from None
    if not isinstance(cfg, dict):
        raise ConfigError(f"{path} must hold one JSON object")
    refuse_unknown(path, cfg, keys)
    for k in required:
        if k not in cfg:
            raise ConfigError(f"{path}: `{k}` is required")
    return cfg


def refuse_unknown(where, d, keys):
    if not isinstance(d, dict):
        raise ConfigError(f"{where} must be an object")
    odd = sorted(k for k in d if k not in keys and not k.startswith("_"))
    if odd:
        raise ConfigError(f"{where}: unknown setting(s) {', '.join(odd)}. It takes: "
                          f"{', '.join(sorted(keys))}")


def config_hex(name, value):
    try:
        out = bytes.fromhex(value)
        check_bytes(name, out)
        return out
    except (TypeError, ValueError):
        raise ConfigError(f"`{name}` is 64 hex characters") from None


def config_number(name, value, low=0):
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not low <= value < 2**32:
        raise ConfigError(f"`{name}` must be a number, at least {low}")
    return value


def quorum_context(cfg):
    """(committee, chain_id, epoch, descriptors), as both daemons configure them."""
    committee = cfg["committee"]
    if not isinstance(committee, list):
        raise ConfigError("`committee` lists the seven signer keys in order")
    committee = tuple(config_hex("committee", k) for k in committee)
    try:
        committee_digest(committee)
        check_int("epoch", cfg["epoch"], 0, 2**64 - 1)
        asset = A.asset_from_display(str(cfg["seq_asset"]))
        return committee, config_hex("chain_id", cfg["chain_id"]), cfg["epoch"], descriptors(asset)
    except ValueError as e:
        raise ConfigError(f"the quorum settings are wrong: {e}") from None


def lock_file(path):
    fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(fd)
        raise ConfigError(f"another process holds {path}; refusing to run twice") from None
    return fd


def lock_inode(path):
    """Hold the existing file at `path` itself, which has no sidecar to delete."""
    fd = os.open(path, os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if not os.path.samestat(os.fstat(fd), os.stat(path)):
            raise OSError("replaced while it was being locked")
    except OSError:
        os.close(fd)
        raise ConfigError(f"another process holds {path}; refusing to run twice") from None
    return fd


def stop_on_signals():
    """An event that SIGINT and SIGTERM set, so a loop ends between rounds."""
    stop = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.set())
    return stop


# ------------------------------------------------------------ durable output

def _sync_dir(path):
    fd = os.open(os.path.dirname(os.path.abspath(path)), os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write_durable(path, text, hold=False):
    """Replace `path` with `text`, on disk before this returns. With `hold`, return
    the new file's descriptor, locked since before the file had its name.

    An OSError does not say whether the replacement happened: read `path` again."""
    tmp = f"{path}.tmp"
    with contextlib.suppress(FileNotFoundError):
        os.unlink(tmp)                           # the name only, never a link's target
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        try:
            if hold:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with os.fdopen(fd, "w", closefd=False) as f:
                f.write(text)
            os.fsync(fd)
            os.replace(tmp, path)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
            raise
        _sync_dir(path)
    except BaseException:
        os.close(fd)
        raise
    if hold:
        return fd
    os.close(fd)


def _size(path):
    try:
        return os.path.getsize(path)
    except FileNotFoundError:
        return 0


def _append_at(path, offset, text):
    """Make `text` the bytes of `path` from `offset`, appending only what is
    missing, and return the end. A torn append is completed, never truncated."""
    want = text.encode()
    size = _size(path)
    if size < offset:
        raise JournalError(f"{path} is missing or shorter than its state file says ({size} of {offset} "
                           f"bytes). Restore the log; never move, edit or truncate it")
    have = b""
    if size > offset:
        with open(path, "rb") as f:
            f.seek(offset)
            have = f.read(len(want) + 1)
    if not want.startswith(have):
        raise JournalError(f"{path} holds records its state file does not know. The state is "
                           f"older than the log: restore the newest state, never an old backup")
    rest = want[len(have):]
    if rest:
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)
        try:
            while rest:
                rest = rest[os.write(fd, rest):]
            os.fsync(fd)
        finally:
            os.close(fd)
        if size == 0:
            _sync_dir(path)
    return offset + len(want)


class Journal:
    """A state file and append-only logs that change together.

    `commit` replaces the state file, which carries the new log lines and where
    each belongs. `flush` then appends them. The state file is the only commit
    point: a crash after it is finished by the next flush, byte for byte.

    A crash just before it can leave the new state at `path.tmp`, signatures and
    all. `load` commits that file if it is exactly what a commit after the
    current state writes, and refuses to start otherwise. `follows(old data or
    None, new data, {log: text})` is the owner's part of that check and raises
    ValueError. The journal also holds a lock on the state file itself.

    A `derived` journal belongs to an owner that signs nothing and can read its
    sources again. It has neither the check nor the lock, and the next commit
    replaces what a crash left."""

    def __init__(self, path, logs, *, derived=False, follows=None):
        self.path = path
        self.logs = dict(logs)
        self.derived, self.follows = derived, follows
        self._outbox = self._empty()
        self._held = None

    def _empty(self):
        return {name: {"offset": 0, "text": ""} for name in self.logs}

    def close(self):
        if self._held is not None:
            os.close(self._held)
            self._held = None

    def load(self):
        """The committed data, or None on a first run. Call flush() next."""
        self.close()
        state = None
        if os.path.exists(self.path):
            if not self.derived:
                self._held = lock_inode(self.path)
            try:
                state = self._read(self.path)
            except (ValueError, KeyError, TypeError) as e:
                raise JournalError(f"{self.path} is corrupt ({type(e).__name__}: {e}). Restore it; "
                                   f"nothing is guessed from the logs") from None
            _sync_dir(self.path)                 # a commit may have failed at just this
        if not self.derived and os.path.lexists(f"{self.path}.tmp"):
            state = self._adopt(f"{self.path}.tmp", state)
        if state is None:
            for path in self.logs.values():
                if _size(path):
                    raise JournalError(f"{path} holds records but there is no state at {self.path}. "
                                       f"Restore the state file: without it the next sequence and "
                                       f"the spent beacons are unknown")
            self._outbox = self._empty()
            return None
        data, self._outbox = state
        return data

    def _read(self, path):
        with open(path) as f:
            saved = json.load(f)
        outbox = {name: {"offset": saved["logs"][name]["offset"],
                         "text": saved["logs"][name]["text"]} for name in self.logs}
        for entry in outbox.values():
            check_int("offset", entry["offset"], 0, 2**63 - 1)
            if not isinstance(entry["text"], str):
                raise ValueError("log text must be a string")
        if not isinstance(saved["data"], dict):
            raise ValueError("data must be an object")
        return saved["data"], outbox

    def _adopt(self, tmp, state):
        """Finish the commit that a crash stopped one rename short, or refuse."""
        try:
            if not stat.S_ISREG(os.lstat(tmp).st_mode):
                raise ValueError("it is not a regular file")
            data, outbox = found = self._read(tmp)
            if found != state:
                old, before = state or (None, self._empty())
                for name, entry in outbox.items():
                    end = before[name]["offset"] + len(before[name]["text"].encode())
                    if not entry["offset"] == end == _size(self.logs[name]):
                        raise ValueError(f"it does not continue {self.logs[name]}")
                if self.follows:
                    self.follows(old, data, {name: entry["text"] for name, entry in outbox.items()})
        except (ValueError, KeyError, TypeError, AttributeError, ZeroDivisionError) as e:
            raise JournalError(
                f"{tmp} is left from an interrupted commit and cannot follow {self.path} "
                f"({type(e).__name__}: {e}). It may hold signatures, so nothing is signed until an "
                f"operator has looked at both. If {self.path} is the newest state and this file is "
                f"only cut short, nothing in it was published: move it away and start again. "
                f"Otherwise restore the newest state") from None
        held = lock_inode(tmp)
        try:
            os.fsync(held)
            os.replace(tmp, self.path)
            _sync_dir(self.path)
        except BaseException:
            os.close(held)
            raise
        self.close()
        self._held = held
        say(f"finished the commit that a crash left in {tmp}")
        return found

    def commit(self, data, lines):
        if any(entry["text"] for entry in self._outbox.values()):
            raise RuntimeError("flush the last commit first")
        outbox = {name: {"offset": entry["offset"],
                         "text": "".join(line + "\n" for line in lines.get(name, ()))}
                  for name, entry in self._outbox.items()}
        text = json.dumps({"data": data, "logs": outbox}, sort_keys=True) + "\n"
        held = write_durable(self.path, text, hold=not self.derived)
        self.close()
        self._held, self._outbox = held, outbox

    def flush(self):
        for name, entry in self._outbox.items():
            end = _append_at(self.logs[name], entry["offset"], entry["text"])
            self._outbox[name] = {"offset": end, "text": ""}

    def replace_log(self, name, path, text):
        """Continue log `name` at `path`, which starts as `text`. Commit next."""
        write_durable(path, text)
        self.logs[name] = path
        self._outbox[name] = {"offset": len(text.encode()), "text": ""}


def compact_json(d):
    return json.dumps(d, sort_keys=True, separators=(",", ":"))


def read_lines(path, offset, max_bytes):
    """(complete lines from byte `offset`, next offset) of a growing local file."""
    size = _size(path)
    if size < offset:
        raise ValueError(f"{path} is shorter than what was already read from it")
    if size == offset:
        return [], offset
    with open(path, "rb") as f:
        f.seek(offset)
        data = f.read(max_bytes)
    end = data.rfind(b"\n") + 1
    if not end and len(data) == max_bytes:
        raise ValueError(f"{path} has a line longer than {max_bytes} bytes")
    return data[:end].split(b"\n")[:-1], offset + end


# --------------------------------------------------------------- the record

def round_record(attestation, leaves, checkpoint, vote, coin):
    """One log line: the signed root, every opening, the vote, and the beacon
    coin the signer set aside for whoever spends this observation."""
    tree = MarketTree(leaves)
    return {"format": 3, "key": attestation.key.hex(), "time": attestation.time,
            "seq_no": attestation.seq_no, "message": attestation.message().hex(),
            "signature": attestation.signature.hex(), "beacon": attestation.beacon.hex(),
            "beacon_coin": {"txid": coin.outpoint[0], "vout": coin.outpoint[1],
                            "expires": coin.expires},
            "openings": [{"leaf": leaf.preimage().hex(),
                          "proof": [h.hex() for h in tree.proof(leaf.market_id)]}
                         for leaf in leaves],
            "checkpoint": checkpoint.message().hex(), "vote": vote[1].hex()}


def proposal_record(attestation, leaves, proposal, coin, *, checkpoint=None, vote=None):
    """One log line for a shared-proposal round, with its vote once chosen."""
    tree = MarketTree(leaves)
    out = {"format": 3, "key": attestation.key.hex(), "time": attestation.time,
           "seq_no": attestation.seq_no, "message": attestation.message().hex(),
           "signature": attestation.signature.hex(), "beacon": attestation.beacon.hex(),
           "beacon_coin": {"txid": coin.outpoint[0], "vout": coin.outpoint[1],
                           "expires": coin.expires},
           "openings": [{"leaf": leaf.preimage().hex(),
                         "proof": [h.hex() for h in tree.proof(leaf.market_id)]}
                        for leaf in leaves],
           "proposal": proposal.message().hex(),
           "proposal_signature": proposal.signature.hex()}
    if checkpoint is not None and vote is not None:
        out["checkpoint"] = checkpoint.message().hex()
        out["vote"] = vote[1].hex()
    return out


def vote_record(checkpoint, vote):
    """One log line for a vote signed after verifying a peer proposal."""
    return {"format": 3, "kind": "vote", "key": vote[0].hex(), "time": checkpoint.step,
            "checkpoint": checkpoint.message().hex(), "vote": vote[1].hex()}


def _unhex(value):
    if not isinstance(value, str):
        raise ValueError("expected a hex string")
    return bytes.fromhex(value)


def root_of(record):
    """The record's root, decoded and not yet verified. ValueError if malformed."""
    return AttestationV3.decode(_unhex(record.get("message")), _unhex(record.get("signature")))


def proposal_of(record):
    """The record's checkpoint proposal, decoded and not yet verified."""
    return CheckpointProposal.decode(_unhex(record.get("proposal")),
                                     _unhex(record.get("proposal_signature")))


def vote_of(record):
    """(checkpoint, (key, signature)) as the coordinator takes them, unverified."""
    return (Checkpoint.decode(_unhex(record.get("checkpoint"))),
            (_unhex(record.get("key")), _unhex(record.get("vote"))))


def openings_of(record):
    """{market id: (leaf, proof)}, unverified."""
    rows = record.get("openings")
    if not isinstance(rows, list) or len(rows) > len(CATALOG):
        raise ValueError("expected a list of openings")
    out = {}
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("proof"), list):
            raise ValueError("malformed opening")
        leaf = MarketLeaf.decode(_unhex(row.get("leaf")))
        if leaf.market_id in out:
            raise ValueError("duplicate opening")
        out[leaf.market_id] = (leaf, tuple(_unhex(h) for h in row["proof"]))
    return out


# --------------------------------------------------------------- the source

class StaticSource:
    """The same prices every minute, for tests and smoke runs. A market that
    gives no samples is taken to have stood still for the whole minute."""
    flat_samples = True

    def __init__(self, markets):
        self.markets = markets

    def snapshot(self, now):
        return {"step": int(now) // 60 * 60, "markets": self.markets}


class JsonSource:
    """A snapshot `{"step": minute, "markets": {symbol: observation}}` from a
    file or a URL, read within a size and a wall-clock bound."""
    flat_samples = False

    def __init__(self, where, timeout):
        self.where, self.timeout = where, timeout

    def snapshot(self, now):
        found = W.fetch(self.where, self.timeout, max_bytes=SNAPSHOT_MAX_BYTES, tail=False)
        if len(found) != 1:
            raise ValueError(f"{self.where} does not hold one snapshot")
        return found[0]


def build_source(spec, timeout):
    if not isinstance(spec, dict) or spec.get("type") not in SOURCE_KEYS:
        raise ConfigError(f"source.type is one of {', '.join(sorted(SOURCE_KEYS))}")
    kind = spec["type"]
    refuse_unknown("source", spec, SOURCE_KEYS[kind])
    where = {"static": "markets", "file": "path", "http": "url"}[kind]
    if where not in spec:
        raise ConfigError(f"source.{where} is required")
    if kind == "static":
        refuse_unknown("source.markets", spec["markets"], {m.symbol for m in CATALOG})
        return StaticSource(spec["markets"])
    if kind == "http":
        F2.check_feed_url(spec["url"], insecure=bool(spec.get("insecure", False)))
    return JsonSource(str(spec[where]), timeout)


# ----------------------------------------------------------- pricing a market

@dataclass(frozen=True)
class Priced:
    """A market's state and the futures legs its last mark came from."""
    state: MarketState
    legs: tuple[int, int] = (0, 0)

    def anchor(self):
        s = self.state
        fund, seconds, cycle = s.leaf.i_fund, s.roll_seconds, s.cycle
        if s.leaf.flags != SESSION_OPEN and s.certified is not None:
            fund, seconds, cycle = s.certified      # held: carry the quorum's own anchor
        return Anchor(s.leaf.market_id, fund, *self.legs, s.premium_e8, seconds, cycle)

    def dump(self):
        s = self.state
        return {"leaf": s.leaf.preimage().hex(), "roll_seconds": s.roll_seconds,
                "premium_e8": s.premium_e8, "cycle": s.cycle,
                "sigma": [s.sigma.factor.numerator, s.sigma.factor.denominator],
                "terminal": s.sigma.terminal,
                "certified": None if s.certified is None else list(s.certified),
                "pending_open": s.pending_open, "pending_dividend": s.pending_dividend,
                "legs": list(self.legs)}

    @classmethod
    def load(cls, d):
        certified = d["certified"]
        state = MarketState(MarketLeaf.decode(_unhex(d["leaf"])), d["roll_seconds"], d["premium_e8"],
                            Sigma(Fraction(*d["sigma"]), d["terminal"]),
                            None if certified is None else tuple(certified), cycle=d["cycle"],
                            pending_open=d["pending_open"], pending_dividend=d["pending_dividend"])
        return cls(state, tuple(d["legs"]))


def _first_state(descriptor, market, obs):
    """A closed market at the first observation, which the same round then opens."""
    if market.roll_seconds:
        f1, f2 = obs["futures"]
        seconds, cycle = obs.get("open_seconds", 0), obs.get("cycle", 0)
        index = futures_index(f1, f2, seconds)
        if index == PRICE_FLOOR:
            return Priced(MarketState.halted_futures(descriptor), (PRICE_FLOOR, PRICE_FLOOR))
        return Priced(MarketState(descriptor.leaf(index, index, 0, 0), seconds, cycle=cycle), (f1, f2))
    price = obs["price"]
    return Priced(MarketState(descriptor.leaf(price, price, 0, 0)))


def advance_market(prior, descriptor, obs, step, *, cert, quorum, flat_samples):
    """(Priced, None), or the prior leaf halted and the reason.

    A market whose observation is missing or unusable is signed as halted at its
    last leaf. Only a market that never had a price stops the whole round."""
    market = CATALOG[descriptor.market_id]
    certified = {} if cert is None else dict(quorum, cert=cert)
    try:
        if not isinstance(obs, dict):
            raise ValueError("no observation in the snapshot")
        odd = sorted(k for k in obs if k not in MARKET_KEYS)
        if odd:
            raise ValueError(f"unknown observation field(s) {', '.join(odd)}")
        crypto = market.regime_class == CRYPTO_24_7
        opened, halted = obs.get("open", True if crypto else None), obs.get("halted", False)
        if type(opened) is not bool or type(halted) is not bool or type(obs.get("delisted", False)) is not bool:
            raise ValueError("open, halted and delisted are booleans, and this market states open")
        if crypto and not opened:
            raise ValueError("a market that trades at all hours cannot close")
        flags = (SESSION_OPEN if opened else 0) | (FEED_HALTED if halted else 0)
        base = prior or _first_state(descriptor, market, obs)
        fields = {k: obs[k] for k in ("price", "open_seconds", "premium_e8", "cycle", "delisted") if k in obs}
        if flags != SESSION_OPEN:
            fields.pop("cycle", None)                # a held market keeps its cycle
        for k in ("futures", "split", "dividend"):
            if obs.get(k) is not None:
                if not isinstance(obs[k], list) or len(obs[k]) != 2:
                    raise ValueError(f"{k} is a list of two integers")
                fields[k] = tuple(obs[k])
        marks = obs.get("samples")
        if marks is None and flat_samples and flags == SESSION_OPEN and not base.state.sigma.terminal:
            index = (futures_index(*fields["futures"], base.state.roll_seconds) if market.roll_seconds
                     else base.state.sigma.index(obs["price"]))
            marks = [mark_price(index, obs.get("premium_e8", 0))] * 11
        if marks is not None:
            if not isinstance(marks, list) or len(marks) != 11:
                raise ValueError("samples are the eleven marks before the closing one")
            fields["samples"] = tuple(zip(range(step - 55, step, 5), marks))
        state = base.state.advance(step, flags, **fields, **certified)
        printed = market.roll_seconds and state.leaf.flags == SESSION_OPEN
        return Priced(state, fields["futures"] if printed else base.legs), None
    except (ValueError, TypeError, KeyError) as e:
        reason = f"{type(e).__name__}: {e}"
    if prior is None:
        raise RoundRefused(f"{market.symbol} has no price to start from ({reason})")
    flags = (prior.state.leaf.flags & SESSION_OPEN) | FEED_HALTED
    try:
        return Priced(prior.state.advance(step, flags, **certified), prior.legs), reason
    except ValueError:
        return Priced(prior.state.advance(step, flags), prior.legs), reason


# --------------------------------------------------------------- the beacons

class SavedPool(BeaconPool):
    """The pool, with a form that survives a restart."""

    def dump(self):
        return {"tau_rot": self.tau_rot, "serial": self._serial,
                "retired": sorted(p.hex() for p in self._retired),
                "coins": [[*c.outpoint, c.program.hex(), c.batch, c.due, c.state] for c in self.coins()],
                "leases": [[x.serial, *x.outpoint, x.program.hex(), x.input_index, x.expires]
                           for _, x in sorted(self._leases.items())]}

    @classmethod
    def load(cls, d):
        pool = cls.__new__(cls)
        pool.tau_rot, pool._serial = d["tau_rot"], d["serial"]
        check_int("tau_rot", pool.tau_rot, 2, 2**32 - 1)
        check_int("serial", pool._serial, 0, 2**63 - 1)
        pool._retired = {_unhex(p) for p in d["retired"]}
        pool._coins, pool._leases = {}, {}
        for txid, vout, program, batch, due, state in d["coins"]:
            coin = BeaconCoin((txid, vout), _unhex(program), batch, due, state)
            check_outpoint(coin.outpoint)
            check_program(coin.program)
            if state not in (ACTIVE, LEASED, ROTATING, SPENT) or coin.outpoint in pool._coins:
                raise ValueError("malformed beacon coin")
            pool._coins[coin.outpoint] = coin
        for serial, txid, vout, program, index, expires in d["leases"]:
            pool._leases[txid, vout] = Lease(serial, (txid, vout), _unhex(program), index, expires)
        if set(pool._leases) != {c.outpoint for c in pool.coins(LEASED)}:
            raise ValueError("leases and leased coins disagree")
        return pool

    def reserve(self, now):
        """Lease the free coin that stays longest. Its program is the one to sign.

        Each round takes a coin of its own, so no two observations promise one
        outpoint. The input index is nominal: whoever confirms a spend reports
        the real one."""
        free = [c for c in self.coins(ACTIVE) if c.due > now]
        if not free:
            raise PoolExhausted("every beacon coin is spent, leased, rotating or due; waiting for "
                                "confirmed rotations in the event file")
        best = min(free, key=lambda c: (-c.due, c.outpoint))
        return self.lease(best.program, 1, now)

    def write_off(self, outpoint):
        """The coin is gone and no usable coin replaced it."""
        coin = self.coin(outpoint)
        if coin.state == SPENT:
            raise ValueError("the beacon coin is already spent")
        self._leases.pop(outpoint, None)
        self._coins[outpoint] = BeaconCoin(coin.outpoint, coin.program, coin.batch, coin.due, SPENT)

    def is_retired(self, program):
        return program in self._retired

    def prune(self, moves):
        """Forget old spent coins, and retired programs no signed move leads to."""
        if len(self.coins(SPENT)) > KEEP_SPENT:
            self.drop_spent()
        live = {c.program for c in self._coins.values() if c.state != SPENT}
        for program in [p for p in moves if p not in live]:
            del moves[program]
        self._retired &= {to for targets in moves.values() for to in targets}


@dataclass(frozen=True)
class PendingRound:
    """Phase-1 signed root, signed proposal and verification state for `core.step`."""
    attestation: AttestationV3
    proposal: CheckpointProposal
    cert_checkpoint: Checkpoint | None = None
    unusable: tuple[int, ...] = ()
    dividend_opens: tuple[int, ...] = ()

    def dump(self):
        return {"message": self.attestation.message().hex(),
                "signature": self.attestation.signature.hex(),
                "proposal": self.proposal.message().hex(),
                "proposal_signature": self.proposal.signature.hex(),
                "cert_checkpoint": (None if self.cert_checkpoint is None
                                    else self.cert_checkpoint.message().hex()),
                "unusable": list(self.unusable),
                "dividend_opens": list(self.dividend_opens)}

    @classmethod
    def load(cls, d):
        att = AttestationV3.decode(_unhex(d["message"]), _unhex(d["signature"]))
        prop = CheckpointProposal.decode(_unhex(d["proposal"]), _unhex(d["proposal_signature"]))
        if (att.key != prop.proposer or att.time != prop.checkpoint.step
                or (att.markets_root, att.seq_no) != (prop.markets_root, prop.seq_no)):
            raise ValueError("pending root and proposal disagree")
        cert_hex = d.get("cert_checkpoint")
        cert_cp = None if cert_hex is None else Checkpoint.decode(_unhex(cert_hex))
        unusable = tuple(d.get("unusable", ()))
        dividend_opens = tuple(d.get("dividend_opens", ()))
        for mid in (*unusable, *dividend_opens):
            check_int("market_id", mid, 0, len(CATALOG) - 1)
        return cls(att, prop, cert_cp, unusable, dividend_opens)


@dataclass
class Core:
    """Everything a restart must not forget."""
    pool: SavedPool
    seq_no: int = 0
    step: int = 0
    markets: dict = field(default_factory=dict)      # market id -> Priced
    moves: dict = field(default_factory=dict)        # program -> programs signed as its successor
    events: int = 0                                  # bytes of the event file already applied
    voted_step: int = 0
    pending: PendingRound | None = None
    peer_seqs: dict = field(default_factory=dict)    # peer key -> (time, seq_no)

    def dump(self):
        out = {"seq_no": self.seq_no, "step": self.step, "voted_step": self.voted_step,
               "events": self.events, "pool": self.pool.dump(),
               "markets": {str(mid): p.dump() for mid, p in self.markets.items()},
               "moves": {frm.hex(): [to.hex() for to in tos] for frm, tos in self.moves.items()}}
        if self.pending is not None:
            out["pending"] = self.pending.dump()
        if self.peer_seqs:
            out["peer_seqs"] = {k.hex(): list(v) for k, v in self.peer_seqs.items()}
        return out

    @classmethod
    def load(cls, d):
        for name in ("seq_no", "step", "events"):
            check_int(name, d[name], 0, 2**64 - 1)
        voted_step = d.get("voted_step", d["step"])
        check_int("voted_step", voted_step, 0, d["step"])
        pending_raw = d.get("pending")
        pending = None if pending_raw is None else PendingRound.load(pending_raw)
        if pending is not None and (voted_step == d["step"]
                                    or pending.proposal.checkpoint.step != d["step"]):
            raise ValueError("pending proposal does not match unvoted step")
        peer_seqs = {}
        for k, pair in d.get("peer_seqs", {}).items():
            key = _unhex(k)
            check_bytes("peer key", key)
            if not isinstance(pair, list) or len(pair) != 2:
                raise ValueError("malformed peer sequence entry")
            check_int("peer time", pair[0], 0, 2**32 - 1)
            check_int("peer seq_no", pair[1], 0, 2**64 - 1)
            peer_seqs[key] = (pair[0], pair[1])
        return cls(SavedPool.load(d["pool"]), d["seq_no"], d["step"],
                   {int(mid): Priced.load(p) for mid, p in d["markets"].items()},
                   {_unhex(frm): [_unhex(to) for to in tos] for frm, tos in d["moves"].items()},
                   d["events"], voted_step, pending, peer_seqs)


# ---------------------------------------------------------------- the signer

def load_config(path):
    return load_json_config(path, CONFIG_KEYS, ("keyfile", "committee", "chain_id", "epoch", "seq_asset",
                                                "source", "beacon"))


def _paths(cfg):
    base = os.path.dirname(os.path.abspath(cfg["keyfile"]))
    log = cfg.get("log") or os.path.join(base, "perp-rounds.log")
    return log, cfg.get("beacon_log") or os.path.join(base, "perp-beacon.log"), cfg.get("state") or log + ".state"


def _marker(cfg):
    """The file beside the key that says this key has a state somewhere."""
    return os.path.abspath(cfg["keyfile"]) + ".initialized"


def load_key(cfg, create=False):
    """The secret key. A new one is made only where nothing was ever signed."""
    keyfile = cfg["keyfile"]
    if create:
        # There is no key file to lock yet, so its directory is held instead:
        # of two that start together one makes the key and the other reads it.
        home = os.path.dirname(os.path.abspath(keyfile))
        os.makedirs(home, mode=0o700, exist_ok=True)
        held = os.open(home, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(held, fcntl.LOCK_EX)
            return _load_key(cfg, keyfile, True)
        finally:
            os.close(held)
    return _load_key(cfg, keyfile, False)


def _load_key(cfg, keyfile, create):
    if os.path.exists(keyfile):
        return S.read_key(keyfile)
    if os.path.lexists(_marker(cfg)) or any(_size(p) for p in _paths(cfg)):
        raise ConfigError(f"no oracle key at {keyfile}, but this signer has signed before. Restore "
                          f"the backup of its key: a new key signs for nothing that pins the old one")
    if not create:
        raise ConfigError(f"no oracle key at {keyfile}. Pass --create-key on a fresh install, or "
                          f"restore the backup")
    return S.make_key(keyfile)


class PerpSigner:
    """Use as a context manager, or call open() and close(): the locks are taken
    before the state is read, so no second signer can act on a stale copy.

    `source` replaces the configured one: any object with `snapshot(now)` and
    the attribute `flat_samples`."""

    def __init__(self, cfg, *, source=None, clock=time.time):
        self._secret = load_key(cfg)
        self.key = A.xonly_pubkey(self._secret)
        self.clock = clock
        self.committee, self.chain_id, self.epoch, self.descriptors = quorum_context(cfg)
        if self.key not in self.committee:
            raise ConfigError(f"this signer's key {self.key.hex()} is not in `committee`")
        self.timeout = config_number("timeout", cfg.get("timeout", 10), 0.1)
        self.poll = config_number("poll", cfg.get("poll", 5), 0.1)
        self.max_age = config_number("max_age", cfg.get("max_age", 120))
        self.certs = cfg.get("certs")
        peers = cfg.get("peers")
        if peers is not None:
            if (not isinstance(peers, list) or not peers
                    or any(not isinstance(p, str) or not p for p in peers)):
                raise ConfigError("`peers` lists at least one peer log path or URL")
            peers = tuple(peers)
        self.peers = peers
        self.leader_timeout = config_number("leader_timeout",
                                            cfg.get("leader_timeout", LEADER_TIMEOUT), 1)
        try:
            self.max_deviation_bps = cfg.get("max_deviation_bps", DEFAULT_MAX_DEVIATION_BPS)
            check_int("max_deviation_bps", self.max_deviation_bps, 0, 5000)
        except ValueError as e:
            raise ConfigError(f"signer config: {e}") from None
        self.source = source or build_source(cfg["source"], self.timeout)
        self.beacon = cfg["beacon"]
        refuse_unknown("beacon", self.beacon, BEACON_KEYS)
        self.events_path = self.beacon.get("events")
        log, beacon_log, state = _paths(cfg)
        self.journal = Journal(state, {"rounds": log, "beacon": beacon_log}, follows=self._follows)
        self._keyfile, self._marker = os.path.abspath(cfg["keyfile"]), _marker(cfg)
        self._marker_synced = False                  # the marker's name may not be on disk yet
        self._log_lock = log + ".lock"
        self._locks = []
        self.core = None
        self._stale = True                           # `core` may not be what the disk has
        self.errors = {}
        self._said = {}

    def __repr__(self):
        return f"PerpSigner({self.key.hex()})"

    # ------------------------------------------------------------ lifecycle

    def open(self):
        try:
            self._lock_key()
            self._locks.append(lock_file(self._log_lock))
            self._load()
        except BaseException:
            self.close()
            raise
        return self

    def _lock_key(self):
        """One process per key file, whatever its other paths are."""
        self._locks.append(lock_inode(self._keyfile))
        mode = stat.S_IMODE(os.fstat(self._locks[-1]).st_mode)
        if S.read_key(self._keyfile) != self._secret:
            raise ConfigError(f"{self._keyfile} changed while the signer was starting")
        if mode not in (0o600, 0o400):
            raise ConfigError(f"{self._keyfile} is mode {mode:04o}. chmod 600 it")

    def _load(self):
        """Take `core` from the disk and publish what no log has yet."""
        data = self.journal.load()
        if data is None:
            if os.path.lexists(self._marker):
                raise JournalError(
                    f"no state at {self.journal.path} and no logs, but {self._marker} says this key has "
                    f"signed. Restore the newest state and the logs: starting again at sequence 1 would "
                    f"contradict what was published. Delete {self._marker} only for a key that has "
                    f"never published anything")
            core = Core(self._new_pool())
        else:
            try:
                bound = data["bound"]
                core = Core.load(data["core"])
            except (ValueError, KeyError, TypeError, ZeroDivisionError) as e:
                raise JournalError(f"{self.journal.path} is corrupt ({type(e).__name__}: {e}). "
                                   f"Restore it") from None
            if bound != self._bound():
                raise JournalError(f"{self.journal.path} belongs to another key, chain or SEQ asset")
            self._mark()
            self.journal.flush()
        self.core, self._stale = core, False

    def _mark(self):
        """Remember beside the key that it has a state, before a log shows it."""
        if not os.path.lexists(self._marker):
            write_durable(self._marker, self.key.hex() + "\n")
        elif not self._marker_synced:
            _sync_dir(self._marker)                  # the write may have failed at just this
        self._marker_synced = True

    def _follows(self, old, new, lines):
        """Raise ValueError unless one tick after `old` commits `new` with `lines`."""
        if new["bound"] != self._bound():
            raise ValueError("it belongs to another key, chain or SEQ asset")
        if old is None and os.path.lexists(self._marker):
            raise ValueError("this key has signed before and its state is missing")
        core = Core.load(new["core"])
        last = Core(None) if old is None else Core.load(old["core"])
        rounds = [json.loads(line) for line in lines["rounds"].splitlines()]
        if len(rounds) > 1 or core.events < last.events or core.voted_step < last.voted_step:
            raise ValueError("it is not one tick later")
        if not rounds:
            if (core.seq_no, core.step, core.voted_step) != (last.seq_no, last.step, last.voted_step):
                raise ValueError("it moves the minute without signing one")
            return
        record = rounds[0]
        has_root = "message" in record
        has_vote = "checkpoint" in record
        has_proposal = "proposal" in record
        if not has_root and not has_vote:
            raise ValueError("its round record signs neither a root nor a vote")
        if has_root:
            root = root_of(record)
            if (core.seq_no != last.seq_no + 1 or core.step <= last.step
                    or (root.seq_no, root.time) != (core.seq_no, core.step)
                    or not root.verify(self.key)):
                raise ValueError("its signed round is not the one its state describes")
            if has_proposal:
                prop = proposal_of(record)
                if (prop.proposer != self.key
                        or (prop.markets_root, prop.seq_no) != (root.markets_root, root.seq_no)
                        or not prop.verify(self.committee, chain_id=self.chain_id, epoch=self.epoch,
                                           step=core.step, market_ids=MARKET_IDS)):
                    raise ValueError("its signed proposal is not the one its state describes")
            elif not has_vote:
                raise ValueError("an unvoted round must carry a proposal")
            if not has_vote and (core.voted_step != last.voted_step
                                 or core.pending is None or core.pending.proposal != prop):
                raise ValueError("its pending proposal disagrees with its state")
        elif (has_proposal or core.seq_no != last.seq_no or core.step != last.step
              or last.voted_step >= last.step):
            raise ValueError("its standalone vote does not match a pending round")
        if has_vote:
            checkpoint, (key, vote) = vote_of(record)
            if (core.voted_step != core.step or core.pending is not None
                    or checkpoint.step != core.step or key != self.key
                    or checkpoint.chain_id != self.chain_id
                    or checkpoint.committee_hash != committee_digest(self.committee)
                    or checkpoint.epoch != self.epoch
                    or not A.schnorr_verify(key, checkpoint.digest(), vote)):
                raise ValueError("its signed round is not the one its state describes")

    def close(self):
        self.journal.close()
        while self._locks:
            os.close(self._locks.pop())

    __enter__ = open

    def __exit__(self, *_):
        self.close()

    def _bound(self):
        return {"key": self.key.hex(), "chain_id": self.chain_id.hex(),
                "seq_asset": next(d.base for d, m in zip(self.descriptors, CATALOG) if m.unit is None).hex()}

    def _new_pool(self):
        """The first run's pool. Later runs take it from the state and never look here."""
        coins = self.beacon.get("coins")
        try:
            if isinstance(coins, str):
                with open(coins) as f:
                    coins = json.load(f)
            if not isinstance(coins, list):
                raise ValueError("beacon.coins is a list, or the path of one")
            programs = {}
            rows = []
            for c in coins:
                nonce = _unhex(c["nonce"])
                if nonce not in programs:
                    programs[nonce] = A.beacon_program(self.key, nonce)
                rows.append((c["txid"], c["vout"], programs[nonce]))
            return SavedPool(rows, self.beacon.get("start", int(self.clock())),
                             batches=self.beacon.get("batches", BATCHES),
                             tau_rot=self.beacon.get("tau_rot", TAU_ROT))
        except (OSError, ValueError, KeyError, TypeError) as e:
            raise ConfigError(f"the beacon pool cannot start ({type(e).__name__}: {e}). Each coin is "
                              f"{{txid, vout, nonce}}") from None

    # --------------------------------------------------------------- beacons

    def _apply_event(self, core, event, now):
        """Apply one event, or write its coin off and return why. ValueError and
        the like if it names no coin or nothing known, which leaves it unread."""
        outpoint = (event["txid"], event["vout"])
        coin = core.pool.coin(outpoint)
        kind = event["event"]
        if kind not in ("recreated", "aborted", "spent", "rotated"):
            raise ValueError(f"unknown event {kind!r}")
        name = f"beacon coin {outpoint[0]}:{outpoint[1]}"
        if coin.state == SPENT:
            say(f"{name} is already spent or written off; its {kind} event changes nothing")
            return None
        try:
            if kind == "recreated":
                core.pool.recreated(outpoint, event["new_txid"], event["input_index"])
            elif kind == "aborted":
                core.pool.abort_rotation(outpoint)
            elif kind == "spent":
                core.pool.write_off(outpoint)
            else:
                program = _unhex(event["program"])
                if program not in core.moves.get(coin.program, ()):
                    raise ValueError("this key never signed that rotation")
                if coin.state != ROTATING or core.pool.is_retired(program):
                    # A published rotation moves any coin at its program, so a
                    # stranger can move one early or to a program already left.
                    core.pool.write_off(outpoint)
                    return f"{name} moved out of turn; written off"
                core.pool.rotated(outpoint, event["new_txid"], event["input_index"], program, now)
        except (ValueError, KeyError, TypeError) as e:
            core.pool.write_off(outpoint)
            return f"{name} written off: its {kind} event does not fit ({type(e).__name__}: {e})"
        return None

    def _read_events(self, core, now):
        """(whether `core` changed, why this pass may not sign or None).

        `core.events` stops before the first event that could not be applied, so
        the signer waits there until the file is put right."""
        if not self.events_path:
            return False, None
        start, trouble = core.events, None
        try:
            lines, _ = read_lines(self.events_path, start, EVENTS_MAX_BYTES)
            if _size(self.events_path) - start > EVENTS_MAX_BYTES:
                trouble = f"{self.events_path} holds more than one pass reads; catching up"
            for line in lines:
                if line.strip():
                    trouble = self._apply_event(core, json.loads(line), now) or trouble
                core.events += len(line) + 1
            if _size(self.events_path) > core.events:
                trouble = trouble or f"{self.events_path} has an incomplete line at byte {core.events}"
        except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError) as e:
            trouble = f"{self.events_path} stopped at byte {core.events} ({type(e).__name__}: {e})"
        return core.events != start, trouble

    def _rotate(self, core, now):
        """Start one overdue batch: a fresh program, and the key's signature for
        each program its coins leave. A publisher sends it to the chain."""
        coins = core.pool.begin_rotation(now)
        if not coins:
            return []
        nonce = os.urandom(32)
        to = A.beacon_program(self.key, nonce)
        lines = []
        for frm in sorted({c.program for c in coins}):
            core.moves.setdefault(frm, []).append(to)
            lines.append(compact_json({
                "kind": "rotation", "key": self.key.hex(), "batch": coins[0].batch, "time": now,
                "from": frm.hex(), "to": to.hex(), "nonce": nonce.hex(),
                "signature": A.rotation_sign(self._secret, frm, to, os.urandom(32)).hex(),
                "coins": [list(c.outpoint) for c in coins if c.program == frm]}))
        return lines

    # ----------------------------------------------------------------- round

    def _snapshot(self, now, last_step):
        """(step, observations), or None when that minute is already signed."""
        try:
            snap = self.source.snapshot(now)
            step, markets = snap["step"], snap["markets"]
            check_step(step)
            if not isinstance(markets, dict):
                raise ValueError("markets must be an object")
        except Exception as e:                       # noqa: BLE001 - any source may be plugged in
            raise RoundRefused(f"no snapshot: {type(e).__name__}: {e}") from None
        if self.max_age and now - step > self.max_age:       # signed or not: the source has stopped
            raise RoundRefused(f"the snapshot's minute {step} is over max_age {self.max_age:g}s old")
        if step <= last_step:
            return None
        if step > now + CLOCK_TOLERANCE:
            raise RoundRefused(f"the snapshot's minute {step} is ahead of this clock")
        return step, markets

    def _certificate(self, step, errors):
        """The valid certificate of the minute before `step`, or None to hold."""
        if not self.certs:
            return None
        try:
            for d in reversed(W.fetch(self.certs, self.timeout, max_bytes=CERTS_TAIL_BYTES)):
                if d.get("step") != step - 60:
                    continue
                cert = QuorumStepCert.decode(_unhex(d.get("cert")))
                if cert.verify(self.committee, chain_id=self.chain_id, epoch=self.epoch,
                               step=step - 60, market_ids=MARKET_IDS):
                    return cert
        except FileNotFoundError:
            return None
        except Exception as e:                       # noqa: BLE001 - a bad certificate means hold
            errors["certs"] = f"{type(e).__name__}: {e}"
        return None

    def _read_peer_records(self, errors):
        found = []
        for peer in self.peers or ():
            try:
                if not peer.startswith(("http://", "https://")):
                    if not stat.S_ISREG(os.stat(peer).st_mode):
                        raise ValueError(f"{peer} is not a regular file")
                found.extend(W.fetch(peer, self.timeout, max_bytes=PEERS_TAIL_BYTES))
            except FileNotFoundError:
                continue
            except Exception as e:                   # noqa: BLE001 - peer failure is isolated
                errors[f"peer {peer}"] = f"{type(e).__name__}: {e}"
        return found

    def _choose_proposal(self, core, step, now, errors, *, own, cert_cp, unusable, dividend_opens):
        """Select and verify the deterministic slot leader's (or unlocked fallback's) proposal."""
        max_rank = min(COMMITTEE_SIZE - 1, max(0, int((now - step) // self.leader_timeout)))
        detector = EquivocationDetector(self.committee)
        equivocators = set()
        prior_seq = {k: seq for k, (t, seq) in core.peer_seqs.items() if t < step}
        seen_roots = {k: [(t, seq)] for k, (t, seq) in core.peer_seqs.items()}
        roots_at_step = {}
        proposals_at_step = {}
        votes_at_step = {}
        committee_hash = committee_digest(self.committee)
        own_prop, own_att, own_openings = own
        if (own_prop.checkpoint.epoch == self.epoch
                and own_prop.checkpoint.committee_hash == committee_hash):
            detector.observe_root(own_att)
            detector.observe_proposal(own_prop)
            roots_at_step[self.key] = (own_att, own_openings)
            proposals_at_step[self.key] = own_prop
            seen_roots.setdefault(self.key, []).append((own_att.time, own_att.seq_no))
        for d in self._read_peer_records(errors):
            if "message" in d:
                try:
                    att = root_of(d)
                    ev = detector.observe_root(att)
                except (ValueError, TypeError):
                    att, ev = None, None
                if ev is not None:
                    equivocators.add(ev.key)
                if att is not None:
                    seen_roots.setdefault(att.key, []).append((att.time, att.seq_no))
                    if att.time < step:
                        prior_seq[att.key] = max(prior_seq.get(att.key, -1), att.seq_no)
                    elif att.time == step and att.key not in roots_at_step:
                        try:
                            openings = openings_of(d)
                            if set(openings) == set(MARKET_IDS) and all(
                                    openings[desc.market_id][0].matches(desc)
                                    and verify_proof(*openings[desc.market_id], att.markets_root)
                                    for desc in self.descriptors):
                                roots_at_step[att.key] = (att, openings)
                        except (ValueError, TypeError):
                            pass
            if "proposal" in d:
                try:
                    prop = proposal_of(d)
                    ev = detector.observe_proposal(prop)
                except (ValueError, TypeError):
                    prop, ev = None, None
                if ev is not None:
                    equivocators.add(ev.key)
                if prop is not None and (
                        (prop.checkpoint.chain_id, prop.checkpoint.committee_hash,
                         prop.checkpoint.epoch, prop.checkpoint.step)
                        == (self.chain_id, committee_hash, self.epoch, step)):
                    proposals_at_step.setdefault(prop.proposer, prop)
            if "checkpoint" in d:
                try:
                    cp, vote = vote_of(d)
                    ev = detector.observe_vote(cp, vote)
                except (ValueError, TypeError):
                    cp, vote, ev = None, None, None
                if ev is not None:
                    equivocators.add(ev.key)
                if cp is not None and (
                        (cp.chain_id, cp.committee_hash, cp.epoch, cp.step)
                        == (self.chain_id, committee_hash, self.epoch, step)):
                    votes_at_step.setdefault(vote[0], (cp, vote))
        for key, pairs in seen_roots.items():
            ordered = sorted(set(pairs))
            if any(t1 == t2 or s1 >= s2 for (t1, s1), (t2, s2) in zip(ordered, ordered[1:])):
                equivocators.add(key)
        coordinator = QuorumCoordinator(self.committee, self.descriptors, chain_id=self.chain_id,
                                        epoch=self.epoch)
        coordinator.begin_step(step)
        for voter_key, (cp, vote) in votes_at_step.items():
            if voter_key not in equivocators:
                with contextlib.suppress(ValueError):
                    coordinator.submit_vote(cp, vote)
        local_leaves = {mid: core.markets[mid].state.leaf for mid in MARKET_IDS}
        local_anchors = {mid: core.markets[mid].anchor() for mid in MARKET_IDS}
        rejections = []
        accepted_seqs = {}
        for rank in range(max_rank + 1):
            index = coordinator.leader(rank)
            key = self.committee[index - 1]
            if key in equivocators:
                rejections.append(f"signer {index} equivocated")
                continue
            prop = proposals_at_step.get(key)
            root_entry = roots_at_step.get(key)
            if prop is None and root_entry is None:
                continue
            if prop is None or root_entry is None:
                rejections.append(f"signer {index}: missing matching root or proposal")
                continue
            att, openings = root_entry
            try:
                coordinator.submit_proposal(
                    prop, att, openings,
                    local_leaves=local_leaves, local_anchors=local_anchors,
                    cert=cert_cp, last_seq_no=prior_seq.get(key),
                    max_deviation_bps=self.max_deviation_bps,
                    unusable=unusable, dividend_opens=dividend_opens,
                )
                accepted_seqs[key] = (att.time, att.seq_no)
            except ValueError as e:
                rejections.append(f"signer {index}: {e}")
        chosen = coordinator.select_proposal(max_rank=max_rank)
        if chosen is not None:
            for key, (t, seq) in accepted_seqs.items():
                prev = core.peer_seqs.get(key)
                if prev is None or t > prev[0]:
                    core.peer_seqs[key] = (t, seq)
            return chosen
        if rejections:
            errors["proposal"] = "; ".join(rejections)
        return None

    def _round(self, core, now, errors):
        """Sign the source's minute into `core` and return the log line, or None."""
        found = None
        if self.peers is not None and core.pending is not None and core.voted_step < core.step:
            if not self.max_age or now - core.step <= self.max_age:
                vote_errors = {}
                own_leaves = [core.markets[mid].state.leaf for mid in MARKET_IDS]
                own_tree = MarketTree(own_leaves)
                own_openings = {leaf.market_id: (leaf, own_tree.proof(leaf.market_id))
                                for leaf in own_leaves}
                chosen = self._choose_proposal(
                    core, core.step, now, vote_errors,
                    own=(core.pending.proposal, core.pending.attestation, own_openings),
                    cert_cp=core.pending.cert_checkpoint,
                    unusable=core.pending.unusable,
                    dividend_opens=core.pending.dividend_opens,
                )
                if chosen is not None:
                    vote = chosen.checkpoint.sign(self._secret, os.urandom(32))
                    core.voted_step = core.step
                    core.pending = None
                    return compact_json(vote_record(chosen.checkpoint, vote))
                try:
                    found = self._snapshot(now, core.step)
                except RoundRefused:
                    errors.update(vote_errors)
                    raise
                if found is None:
                    errors.update(vote_errors)
                    return None
        if found is None:
            found = self._snapshot(now, core.step)
        if found is None:
            return None
        step, observed = found
        cert = self._certificate(step, errors)
        quorum = dict(committee=self.committee, chain_id=self.chain_id, epoch=self.epoch,
                      market_ids=MARKET_IDS)
        unusable = []
        dividend_opens = []
        for descriptor, market in zip(self.descriptors, CATALOG):
            mid = market.market_id
            prior = core.markets.get(mid)
            obs = observed.get(market.symbol)
            priced, reason = advance_market(
                prior, descriptor, obs, step,
                cert=cert, quorum=quorum, flat_samples=self.source.flat_samples)
            core.markets[mid] = priced
            if reason is not None:
                errors[market.symbol] = f"unusable observation: {reason}"
                unusable.append(mid)
            elif (priced.state.leaf.flags == SESSION_OPEN
                  and ((isinstance(obs, dict) and obs.get("dividend") is not None)
                       or (prior is not None and prior.state.pending_dividend))):
                dividend_opens.append(mid)
        if len(unusable) == len(CATALOG):
            raise RoundRefused("the snapshot has no usable observation of any market")
        coin = core.pool.reserve(now)
        core.seq_no += 1
        core.step = step
        priced = [core.markets[mid] for mid in MARKET_IDS]
        leaves = [p.state.leaf for p in priced]
        tree = MarketTree(leaves)
        attestation = AttestationV3(self.key, step, tree.root, core.seq_no,
                                    coin.program).sign(self._secret, os.urandom(32))
        checkpoint = Checkpoint(self.chain_id, committee_digest(self.committee), self.epoch, step,
                                tuple(p.anchor() for p in priced))
        if self.peers is None:
            vote = checkpoint.sign(self._secret, os.urandom(32))
            core.voted_step = step
            core.pending = None
            return compact_json(round_record(attestation, leaves, checkpoint, vote, coin))
        proposal = CheckpointProposal(self.key, tree.root, core.seq_no,
                                      checkpoint).sign(self._secret, os.urandom(32))
        openings = {leaf.market_id: (leaf, tree.proof(leaf.market_id)) for leaf in leaves}
        cert_cp = None if cert is None else cert.checkpoint
        unusable_t, div_t = tuple(unusable), tuple(dividend_opens)
        chosen = self._choose_proposal(
            core, step, now, errors,
            own=(proposal, attestation, openings),
            cert_cp=cert_cp, unusable=unusable_t, dividend_opens=div_t,
        )
        if chosen is not None:
            vote = chosen.checkpoint.sign(self._secret, os.urandom(32))
            core.voted_step = step
            core.pending = None
            return compact_json(proposal_record(attestation, leaves, proposal, coin,
                                                checkpoint=chosen.checkpoint, vote=vote))
        core.pending = PendingRound(attestation, proposal, cert_cp, unusable_t, div_t)
        return compact_json(proposal_record(attestation, leaves, proposal, coin))

    def tick(self):
        """One pass. Returns the number of rounds signed, 0 or 1; `errors` says
        what was refused and which markets had no usable observation.

        After an exception nobody knows whether the state file was replaced, so
        the next pass starts from the disk and never from memory."""
        if self._stale:
            self._load()
        self._stale = True
        signed = self._tick()
        self._stale = False
        return signed

    def _tick(self):
        self.journal.flush()
        now = int(self.clock())
        errors = {}
        core = copy.deepcopy(self.core)
        lines = {"rounds": [], "beacon": []}
        changed, blocked = self._read_events(core, now)
        if blocked:
            errors["events"] = blocked               # a coin it names may be the one to sign
        else:
            lines["beacon"] = self._rotate(core, now)
            trial = copy.deepcopy(core)              # a refused round must not undo the above
            try:
                line = self._round(trial, now, errors)
                if line is not None:
                    lines["rounds"].append(line)
                    core = trial
            except (RoundRefused, PoolExhausted) as e:
                errors["round"] = str(e)
        if changed or lines["rounds"] or lines["beacon"]:
            core.pool.prune(core.moves)
            self.journal.commit({"bound": self._bound(), "core": core.dump()}, lines)
            self.core = core
            self._mark()
            self.journal.flush()
        self._report(errors)
        return len(lines["rounds"])

    def _report(self, errors):
        """Say each change once."""
        for name, e in errors.items():
            if self._said.get(name) != e:
                say(f"{name}: {e}")
        for name in self._said:
            if name not in errors:
                say(f"{name}: well again")
        self.errors = self._said = errors

    def run_forever(self, stop):
        run_rounds(self.tick, self.poll, stop, say)


def run_rounds(once, interval, stop, log):
    """Call `once` every `interval` seconds until `stop`. Five failures in a row
    exit for the supervisor: a daemon that quietly stopped looks healthy."""
    failures = 0
    while not stop.is_set():
        try:
            once()
            failures = 0
        except Exception as e:                       # noqa: BLE001 - reported, then bounded
            failures += 1
            log(f"round failed ({failures}): {type(e).__name__}: {e}")
            if failures >= MAX_FAILURES:
                raise SystemExit(1) from None
        stop.wait(interval)
    log("stopped")
