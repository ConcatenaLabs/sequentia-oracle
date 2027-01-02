# Copyright (c) 2027 The Sequentia developers
# Distributed under the MIT software license.
"""The format-3 signer: one root over all 25 perpetual markets and one
QuorumStepCert vote per UTC minute, under a staggered pool of beacon coins.

It holds the oracle key, serves nothing and talks to no node. Each tick it

    1. reads what confirmed on chain from the beacon event file,
    2. starts the rotation of one overdue beacon batch,
    3. reads the source, and for a minute it has not signed yet advances every
       market: without `peers` it signs the root and its own vote as one line;
       with `peers` it flushes the root and a `CheckpointProposal` line first,
       then verifies peer logs and appends a separate `"kind": "vote"` line once
       the slot leader's (or timed-out fallback leader's) proposal qualifies.

Two roots at one time or sequence, or two votes for one minute, burn 95% of the
signer's bond. So everything a tick signs is in the state file before any of it
is in a log (`Journal`), and a restart publishes those same bytes rather than
signing again. See doc/runbook.md, "The format-3 signer".
"""

import concurrent.futures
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
from dataclasses import dataclass, field, replace
from fractions import Fraction

from . import attestation as A
from . import feed as F2
from . import signer as S
from . import watcher as W
from .perp_beacon_pool import (ACTIVE, BATCHES, LEASED, ROTATING, SPENT, TAU_ROT, BeaconCoin,
                               BeaconPool, Lease, PoolExhausted, check_outpoint, check_program)
from .perp_catalog import CATALOG, CRYPTO_24_7, ROLL_SECONDS, descriptors
from .perp_coordinator import DEFAULT_MAX_DEVIATION_BPS, EquivocationDetector, QuorumCoordinator
from .perp_feed import (E8, PRICE_FLOOR, MarketState, Sigma, base_funding, futures_index,
                        mark_price, roll_delta, round_half_away)
from .perp_format3 import (FEED_HALTED, MIN_TIME, Q32, SESSION_OPEN, AttestationV3, MarketLeaf,
                           MarketTree, check_bytes, check_int, verify_proof)
from .perp_quorum import (COMMITTEE_SIZE, THRESHOLD, Anchor, Checkpoint, CheckpointProposal,
                          QuorumStepCert, check_step, committee_digest)

ConfigError = S.ConfigError

CONFIG_KEYS = ("keyfile", "committee", "chain_id", "epoch", "seq_asset", "log", "beacon_log",
               "state", "source", "certs", "peers", "leader_timeout", "max_deviation_bps",
               "max_premium_e8", "max_funding_rate_e8", "max_spread_bps",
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
MAX_ROOTS_PER_KEY_STEP = 4
MAX_RECORDS_PER_KEY_STEP = 4
MAX_BAD_CACHE = 8192

_peer_reading_lock = threading.Lock()
_peer_reading = set()


def _remember_bad(cache, key, value=True):
    if key not in cache and len(cache) >= MAX_BAD_CACHE:
        cache.pop(next(iter(cache)))
    cache[key] = value


def _peer_key(peer):
    return peer if peer.startswith(("http://", "https://")) else os.path.abspath(peer)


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


def _sync_certified_priced(priced, anchor):
    """Align persisted market state with a verified certified `anchor`."""
    s = priced.state
    certified = (anchor.i_fund, anchor.roll_seconds, anchor.cycle)
    if s.leaf.flags == SESSION_OPEN:
        return replace(priced, state=replace(s, certified=certified))
    handoff_held = s.cycle == anchor.cycle + 1 and anchor.roll_seconds == ROLL_SECONDS
    kept_cycle = s.cycle if handoff_held else anchor.cycle
    legs = (anchor.f1, anchor.f2) if CATALOG[anchor.market_id].roll_seconds else priced.legs
    return Priced(replace(s, premium_e8=anchor.premium_e8, certified=certified,
                          cycle=kept_cycle), legs)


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


def _certified_legs(cert, market_id, fallback):
    if cert is None:
        return fallback
    anchor = next((a for a in cert.checkpoint.anchors if a.market_id == market_id), None)
    return fallback if anchor is None else (anchor.f1, anchor.f2)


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
        if market.roll_seconds:
            if state.leaf.flags == SESSION_OPEN:
                legs = fields["futures"]
            else:
                legs = _certified_legs(cert, descriptor.market_id, base.legs)
        else:
            legs = base.legs
        return Priced(state, legs), None
    except (ValueError, TypeError, KeyError) as e:
        reason = f"{type(e).__name__}: {e}"
    if prior is None:
        raise RoundRefused(f"{market.symbol} has no price to start from ({reason})")
    flags = (prior.state.leaf.flags & SESSION_OPEN) | FEED_HALTED
    held_legs = (_certified_legs(cert, descriptor.market_id, prior.legs)
                 if market.roll_seconds else prior.legs)
    try:
        return Priced(prior.state.advance(step, flags, **certified), held_legs), reason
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
    published_at: int | None = None
    roll_targets: tuple[tuple[int, int, int], ...] = ()
    cert_required: bool = False

    def dump(self):
        out = {"message": self.attestation.message().hex(),
               "signature": self.attestation.signature.hex(),
               "proposal": self.proposal.message().hex(),
               "proposal_signature": self.proposal.signature.hex(),
               "cert_checkpoint": (None if self.cert_checkpoint is None
                                   else self.cert_checkpoint.message().hex()),
               "unusable": list(self.unusable),
               "dividend_opens": list(self.dividend_opens)}
        if self.published_at is not None:
            out["published_at"] = self.published_at
        if self.roll_targets:
            out["roll_targets"] = [list(item) for item in self.roll_targets]
        if self.cert_required:
            out["cert_required"] = True
        return out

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
        published_at = d.get("published_at")
        if published_at is not None:
            check_int("published_at", published_at, 0, 2**64 - 1)
        roll_targets = []
        for item in d.get("roll_targets", ()):
            if not isinstance(item, (list, tuple)) or len(item) != 3:
                raise ValueError("malformed roll target")
            mid, seconds, cycle = item
            check_int("market_id", mid, 0, len(CATALOG) - 1)
            check_int("roll_seconds", seconds, 0, CATALOG[mid].roll_seconds)
            check_int("cycle", cycle, 0, 2**32 - 1)
            roll_targets.append((mid, seconds, cycle))
        cert_required = d.get("cert_required", False)
        if type(cert_required) is not bool:
            raise ValueError("malformed cert_required flag")
        return cls(att, prop, cert_cp, unusable, dividend_opens, published_at,
                   tuple(roll_targets), cert_required)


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
    cert_step: int = 0
    cert_checkpoint: Checkpoint | None = None

    def dump(self):
        out = {"seq_no": self.seq_no, "step": self.step, "voted_step": self.voted_step,
               "events": self.events, "pool": self.pool.dump(),
               "markets": {str(mid): p.dump() for mid, p in self.markets.items()},
               "moves": {frm.hex(): [to.hex() for to in tos] for frm, tos in self.moves.items()}}
        if self.pending is not None:
            out["pending"] = self.pending.dump()
        if self.peer_seqs:
            out["peer_seqs"] = {k.hex(): list(v) for k, v in self.peer_seqs.items()}
        if self.cert_step:
            out["cert_step"] = self.cert_step
        if self.cert_checkpoint is not None:
            out["cert_checkpoint"] = self.cert_checkpoint.message().hex()
        return out

    @classmethod
    def load(cls, d):
        for name in ("seq_no", "step", "events"):
            check_int(name, d[name], 0, 2**64 - 1)
        voted_step = d.get("voted_step", d["step"])
        check_int("voted_step", voted_step, 0, d["step"])
        cert_step = d.get("cert_step", 0)
        check_int("cert_step", cert_step, 0, 2**32 - 1)
        cert_cp_hex = d.get("cert_checkpoint")
        cert_cp = None if cert_cp_hex is None else Checkpoint.decode(_unhex(cert_cp_hex))
        if cert_cp is not None and cert_cp.step != cert_step:
            raise ValueError("certified checkpoint disagrees with cert_step")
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
                   d["events"], voted_step, pending, peer_seqs, cert_step, cert_cp)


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
            self.max_premium_e8 = cfg.get("max_premium_e8")
            if self.max_premium_e8 is not None:
                check_int("max_premium_e8", self.max_premium_e8, 0, 2_000_000)
            self.max_funding_rate_e8 = cfg.get("max_funding_rate_e8")
            if self.max_funding_rate_e8 is not None:
                check_int("max_funding_rate_e8", self.max_funding_rate_e8, 0, 100_000)
            self.max_spread_bps = cfg.get("max_spread_bps")
            if self.max_spread_bps is not None:
                check_int("max_spread_bps", self.max_spread_bps, 0, 5000)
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
        self._peer_pool = None
        self._peer_inflight = {}
        self._reset_peer_cache()

    def _reset_peer_cache(self):
        self._detector = EquivocationDetector(self.committee)
        self._equivocators = set()
        self._cache_step = 0
        self._verified_roots = {}
        self._prior_roots = {}
        self._step_roots = {}
        self._verified_openings = {}
        self._verified_proposals = {}
        self._proposal_msgs = {}
        self._verified_votes = {}
        self._vote_msgs = {}
        self._bad_roots = {}
        self._bad_proposals = {}
        self._bad_votes = {}
        self._verified_certs = {}
        self._bad_certs = {}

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

    def _matches_context(self, cp):
        return (cp is not None
                and (cp.chain_id, cp.committee_hash, cp.epoch)
                == (self.chain_id, committee_digest(self.committee), self.epoch))

    def _valid_checkpoint(self, cp):
        return (self._matches_context(cp)
                and tuple(a.market_id for a in cp.anchors) == MARKET_IDS)

    def _normalize_core(self, core):
        """Clear foreign-context certified checkpoints and repair stale pending baselines."""
        changed = False
        if core.cert_checkpoint is not None and not self._matches_context(core.cert_checkpoint):
            core.cert_checkpoint = None
            changed = True
        pending = core.pending
        if pending is not None:
            p_cp = pending.cert_checkpoint
            cert_required = pending.cert_required
            if p_cp is not None and not self._matches_context(p_cp):
                p_cp = None
                cert_required = False
            elif not self._matches_context(pending.proposal.checkpoint):
                cert_required = False
            valid_core_cp = (
                core.cert_checkpoint
                if (self._valid_checkpoint(core.cert_checkpoint)
                    and core.cert_step <= core.cert_checkpoint.step <= core.step - 60)
                else None
            )
            if p_cp is not None and (not self._valid_checkpoint(p_cp)
                                     or p_cp.step < core.cert_step
                                     or p_cp.step > core.step - 60):
                if valid_core_cp is not None:
                    p_cp = valid_core_cp
                    cert_required = False
                else:
                    p_cp = None
                    cert_required = (core.cert_step > 0
                                     and self._matches_context(pending.proposal.checkpoint))
            elif p_cp is not None:
                cert_required = False
            elif cert_required and valid_core_cp is not None:
                p_cp = valid_core_cp
                cert_required = False
            if p_cp != pending.cert_checkpoint or cert_required != pending.cert_required:
                core.pending = replace(pending, cert_checkpoint=p_cp, cert_required=cert_required)
                changed = True
        return changed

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
            self._normalize_core(core)
            self._mark()
            self.journal.flush()
        self._reset_peer_cache()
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
        self._normalize_core(core)
        if old is not None:
            self._normalize_core(last)
        rounds = [json.loads(line) for line in lines["rounds"].splitlines()]
        if (len(rounds) > 1 or core.events < last.events or core.voted_step < last.voted_step
                or core.cert_step < last.cert_step):
            raise ValueError("it is not one tick later")
        if (core.cert_checkpoint is not None
                and not self._valid_checkpoint(core.cert_checkpoint)):
            raise ValueError("its certified checkpoint belongs to another context")
        if (last.cert_checkpoint is not None and core.cert_step == last.cert_step
                and core.cert_checkpoint != last.cert_checkpoint):
            raise ValueError("its certified checkpoint changed without advancing cert_step")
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
        if self._peer_pool is not None:
            self._peer_pool.shutdown(wait=False, cancel_futures=True)
            self._peer_pool = None
        self._peer_inflight.clear()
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

    def _certificate(self, step, errors, *, min_step=MIN_TIME):
        """Newest valid certificate in `[min_step, step - 60]`, or None to hold."""
        if not self.certs or min_step > step - 60:
            return None
        try:
            rows = W.fetch(self.certs, self.timeout, max_bytes=CERTS_TAIL_BYTES)
        except FileNotFoundError:
            return None
        except Exception as e:                       # noqa: BLE001 - a bad certificate means hold
            errors["certs"] = f"{type(e).__name__}: {e}"
            return None
        floor = max(MIN_TIME, min_step)
        candidates = sorted(
            (d for d in reversed(rows)
             if type(d.get("step")) is int and floor <= d["step"] <= step - 60
             and d["step"] % 60 == 0),
            key=lambda d: d["step"],
            reverse=True,
        )
        bad = None
        for d in candidates:
            raw_hex = d.get("cert")
            cache_key = (d["step"], raw_hex) if isinstance(raw_hex, str) else None
            if cache_key is not None:
                cached = self._verified_certs.get(cache_key)
                if cached is not None:
                    if bad is not None:
                        errors["certs"] = bad
                    return cached
                bad_err = self._bad_certs.get(cache_key)
                if bad_err is not None:
                    if bad is None:
                        bad = bad_err
                    continue
            try:
                cert = QuorumStepCert.decode(_unhex(raw_hex))
                if cert.verify(self.committee, chain_id=self.chain_id, epoch=self.epoch,
                               step=d["step"], market_ids=MARKET_IDS):
                    if cache_key is not None:
                        if len(self._verified_certs) >= 32:
                            self._verified_certs.pop(next(iter(self._verified_certs)))
                        self._verified_certs[cache_key] = cert
                    if bad is not None:
                        errors["certs"] = bad
                    return cert
                err_msg = "ValueError: invalid quorum step certificate"
            except Exception as e:                   # noqa: BLE001
                err_msg = f"{type(e).__name__}: {e}"
            if cache_key is not None:
                _remember_bad(self._bad_certs, cache_key, err_msg)
            if bad is None:
                bad = err_msg
        if bad is not None:
            errors["certs"] = bad
        return None

    def _read_peer_records(self, errors):
        if not self.peers:
            return []
        unique_peers = []
        seen_keys = set()
        for peer in self.peers:
            pkey = _peer_key(peer)
            if pkey not in seen_keys:
                seen_keys.add(pkey)
                unique_peers.append((peer, pkey))
        if self._peer_pool is None:
            self._peer_pool = concurrent.futures.ThreadPoolExecutor(
                max_workers=len(unique_peers), thread_name_prefix="perp-peer")
        deadline = time.monotonic() + self.timeout
        timeout = self.timeout

        def read_file_peer(peer, pkey):
            with _peer_reading_lock:
                if pkey in _peer_reading:
                    raise TimeoutError(f"{peer} previous read still blocked")
                _peer_reading.add(pkey)
            try:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    raise TimeoutError(f"{peer} exceeded {timeout:g}s")
                fd = os.open(peer, os.O_RDONLY | os.O_NONBLOCK)
                try:
                    if not stat.S_ISREG(os.fstat(fd).st_mode):
                        raise ValueError(f"{peer} is not a regular file")
                finally:
                    os.close(fd)
                return W.fetch(peer, rem, max_bytes=PEERS_TAIL_BYTES)
            finally:
                with _peer_reading_lock:
                    _peer_reading.discard(pkey)

        def read_url_peer(peer):
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError(f"{peer} exceeded {timeout:g}s")
            return W.fetch(peer, rem, max_bytes=PEERS_TAIL_BYTES)

        active = []
        for peer, pkey in unique_peers:
            prior = self._peer_inflight.get(pkey)
            if prior is not None:
                if not prior.done():
                    errors[f"peer {peer}"] = f"TimeoutError: {peer} previous read still blocked"
                    continue
                self._peer_inflight.pop(pkey, None)
            is_url = peer.startswith(("http://", "https://"))
            if not is_url:
                with _peer_reading_lock:
                    if pkey in _peer_reading:
                        errors[f"peer {peer}"] = f"TimeoutError: {peer} previous read still blocked"
                        continue
            fut = self._peer_pool.submit(read_url_peer if is_url else read_file_peer,
                                         *([peer] if is_url else [peer, pkey]))
            self._peer_inflight[pkey] = fut
            active.append((peer, pkey, fut))
        if active:
            concurrent.futures.wait([fut for _, _, fut in active],
                                    timeout=max(0.0, deadline - time.monotonic()))
        found = []
        for peer, pkey, fut in active:
            if not fut.done():
                fut.cancel()
                errors[f"peer {peer}"] = f"TimeoutError: {peer} exceeded {self.timeout:g}s"
                continue
            self._peer_inflight.pop(pkey, None)
            try:
                found.extend(fut.result())
            except FileNotFoundError:
                continue
            except Exception as e:                   # noqa: BLE001 - peer failure is isolated
                errors[f"peer {peer}"] = f"{type(e).__name__}: {e}"
        return found

    def _advance_peer_cache(self, step):
        if step <= self._cache_step:
            return
        for raw, att in self._verified_roots.items():
            if att.time < step:
                prior = self._prior_roots.get(att.key)
                if prior is None or att.seq_no > prior[1].seq_no:
                    self._prior_roots[att.key] = (raw, att)
        self._detector.forget_before(step, max_time=step)
        self._equivocators.clear()
        self._verified_roots = {
            raw: att for raw, att in self._prior_roots.values() if att.time <= step
        }
        self._step_roots.clear()
        self._verified_openings.clear()
        self._verified_proposals.clear()
        self._proposal_msgs.clear()
        self._verified_votes.clear()
        self._vote_msgs.clear()
        self._bad_roots.clear()
        self._bad_proposals.clear()
        self._bad_votes.clear()
        self._cache_step = step

    def _choose_proposal(self, core, step, now, errors, *, own, cert_cp, unusable, dividend_opens,
                         published_at=None, first_pass=False, local_anchors=None):
        """Select and verify the deterministic slot leader's (or unlocked fallback's) proposal."""
        self._advance_peer_cache(step)
        if first_pass:
            max_rank = 0
        else:
            origin = step if published_at is None else published_at
            elapsed = max(0, now - origin)
            max_rank = min(COMMITTEE_SIZE - 1, int(elapsed // self.leader_timeout))
        prior_seq = {k: seq for k, (t, seq) in core.peer_seqs.items() if t < step}
        for raw, att in list(self._prior_roots.values()):
            if att.time < step:
                prior_seq[att.key] = max(prior_seq.get(att.key, -1), att.seq_no)
        roots_at_step = {}
        proposals_at_step = {}
        votes_at_step = {}
        prior_root_candidates = {}
        committee_hash = committee_digest(self.committee)
        committee_set = frozenset(self.committee)
        own_prop, own_att, own_openings = own
        if (own_prop.checkpoint.epoch == self.epoch
                and own_prop.checkpoint.committee_hash == committee_hash):
            own_root_raw = (own_att.message(), own_att.signature)
            if own_root_raw not in self._verified_roots:
                ev_r = self._detector.observe_root(own_att)
                if ev_r is not None:
                    self._equivocators.add(ev_r.key)
                self._verified_roots[own_root_raw] = own_att
            own_step_msgs = self._step_roots.setdefault(self.key, set())
            own_step_msgs.add((own_att.message(), own_att.seq_no))
            if len(own_step_msgs) > 1:
                self._equivocators.add(self.key)
            self._verified_openings[step, own_att.markets_root] = own_openings
            own_prop_raw = (own_prop.message(), own_prop.signature)
            if own_prop_raw not in self._verified_proposals:
                ev_p = self._detector.observe_proposal(own_prop)
                if ev_p is not None:
                    self._equivocators.add(ev_p.key)
                self._verified_proposals[own_prop_raw] = own_prop
            own_prop_msgs = self._proposal_msgs.setdefault(self.key, set())
            own_prop_msgs.add(own_prop.message())
            if len(own_prop_msgs) > 1:
                self._equivocators.add(self.key)
            roots_at_step[self.key] = (own_att, own_openings)
            proposals_at_step[self.key] = own_prop
        for d in self._read_peer_records(errors):
            if "message" in d:
                att = None
                try:
                    raw_pair = (_unhex(d.get("message")), _unhex(d.get("signature")))
                except (ValueError, TypeError):
                    raw_pair = None
                if raw_pair is not None and raw_pair not in self._bad_roots:
                    att = self._verified_roots.get(raw_pair)
                    if att is None:
                        try:
                            cand = AttestationV3.decode(*raw_pair)
                        except (ValueError, TypeError):
                            _remember_bad(self._bad_roots, raw_pair)
                            cand = None
                        if cand is not None:
                            if cand.key not in committee_set:
                                _remember_bad(self._bad_roots, raw_pair)
                            elif cand.time > step:
                                pass
                            elif cand.time == step:
                                step_msgs = self._step_roots.setdefault(cand.key, set())
                                if (cand.message(), cand.seq_no) in step_msgs:
                                    pass
                                elif len(step_msgs) < MAX_ROOTS_PER_KEY_STEP:
                                    try:
                                        ev = self._detector.observe_root(cand)
                                    except (ValueError, TypeError):
                                        _remember_bad(self._bad_roots, raw_pair)
                                    else:
                                        step_msgs.add((cand.message(), cand.seq_no))
                                        if ev is not None or len(step_msgs) > 1:
                                            self._equivocators.add(cand.key)
                                        self._verified_roots[raw_pair] = cand
                                        att = cand
                            else:
                                prev_t = core.peer_seqs.get(cand.key, (0, -1))[0]
                                if not (cand.time < step - 60 and prev_t and cand.time < prev_t):
                                    if cand.seq_no > prior_seq.get(cand.key, -1):
                                        prior_root_candidates.setdefault(cand.key, []).append(
                                            (cand.seq_no, raw_pair, cand))
                if att is not None:
                    if att.time < step:
                        prior_seq[att.key] = max(prior_seq.get(att.key, -1), att.seq_no)
                    elif att.time == step and att.key not in roots_at_step:
                        openings = self._verified_openings.get((step, att.markets_root))
                        if openings is None and "openings" in d:
                            try:
                                cand_open = openings_of(d)
                                if set(cand_open) == set(MARKET_IDS) and all(
                                        cand_open[desc.market_id][0].matches(desc)
                                        and verify_proof(*cand_open[desc.market_id], att.markets_root)
                                        for desc in self.descriptors):
                                    self._verified_openings[step, att.markets_root] = cand_open
                                    openings = cand_open
                            except (ValueError, TypeError):
                                openings = None
                        if openings is not None:
                            roots_at_step[att.key] = (att, openings)
            if "proposal" in d:
                prop = None
                try:
                    raw_prop = (_unhex(d.get("proposal")), _unhex(d.get("proposal_signature")))
                except (ValueError, TypeError):
                    raw_prop = None
                if raw_prop is not None and raw_prop not in self._bad_proposals:
                    prop = self._verified_proposals.get(raw_prop)
                    if prop is None:
                        try:
                            cand_prop = CheckpointProposal.decode(*raw_prop)
                        except (ValueError, TypeError):
                            _remember_bad(self._bad_proposals, raw_prop)
                            cand_prop = None
                        if cand_prop is not None:
                            cp_p = cand_prop.checkpoint
                            if (cand_prop.proposer not in committee_set
                                    or cp_p.step < step
                                    or (cp_p.chain_id, cp_p.committee_hash)
                                    != (self.chain_id, committee_hash)):
                                _remember_bad(self._bad_proposals, raw_prop)
                            elif cp_p.step == step:
                                seen_p = self._proposal_msgs.setdefault(cand_prop.proposer, set())
                                if cand_prop.message() in seen_p:
                                    pass
                                elif len(seen_p) < MAX_RECORDS_PER_KEY_STEP:
                                    try:
                                        ev = self._detector.observe_proposal(cand_prop)
                                    except (ValueError, TypeError):
                                        _remember_bad(self._bad_proposals, raw_prop)
                                    else:
                                        seen_p.add(cand_prop.message())
                                        if ev is not None or len(seen_p) > 1:
                                            self._equivocators.add(cand_prop.proposer)
                                        self._verified_proposals[raw_prop] = cand_prop
                                        prop = cand_prop
                if prop is not None and (
                        (prop.checkpoint.chain_id, prop.checkpoint.committee_hash,
                         prop.checkpoint.epoch, prop.checkpoint.step)
                        == (self.chain_id, committee_hash, self.epoch, step)):
                    proposals_at_step.setdefault(prop.proposer, prop)
            if "checkpoint" in d:
                cached_vote = None
                try:
                    raw_vote = (_unhex(d.get("checkpoint")), _unhex(d.get("key")),
                                _unhex(d.get("vote")))
                except (ValueError, TypeError):
                    raw_vote = None
                if raw_vote is not None and raw_vote not in self._bad_votes:
                    cached_vote = self._verified_votes.get(raw_vote)
                    if cached_vote is None:
                        try:
                            cand_cp = Checkpoint.decode(raw_vote[0])
                            cand_vote = (raw_vote[1], raw_vote[2])
                        except (ValueError, TypeError):
                            _remember_bad(self._bad_votes, raw_vote)
                            cand_cp = cand_vote = None
                        if cand_cp is not None:
                            if (cand_vote[0] not in committee_set
                                    or cand_cp.step < step
                                    or (cand_cp.chain_id, cand_cp.committee_hash)
                                    != (self.chain_id, committee_hash)):
                                _remember_bad(self._bad_votes, raw_vote)
                            elif cand_cp.step == step:
                                seen_v = self._vote_msgs.setdefault(cand_vote[0], set())
                                if raw_vote[0] in seen_v:
                                    pass
                                elif len(seen_v) < MAX_RECORDS_PER_KEY_STEP:
                                    try:
                                        ev = self._detector.observe_vote(cand_cp, cand_vote)
                                    except (ValueError, TypeError):
                                        _remember_bad(self._bad_votes, raw_vote)
                                    else:
                                        seen_v.add(raw_vote[0])
                                        if ev is not None or len(seen_v) > 1:
                                            self._equivocators.add(cand_vote[0])
                                        cached_vote = (cand_cp, cand_vote)
                                        self._verified_votes[raw_vote] = cached_vote
                if cached_vote is not None:
                    cp, vote = cached_vote
                    if ((cp.chain_id, cp.committee_hash, cp.epoch, cp.step)
                            == (self.chain_id, committee_hash, self.epoch, step)):
                        votes_at_step.setdefault(vote[0], (cp, vote))
        for key, cands in prior_root_candidates.items():
            for seq_no, raw_pair, cand in sorted(cands, key=lambda item: item[0], reverse=True):
                if seq_no <= prior_seq.get(key, -1) or raw_pair in self._bad_roots:
                    continue
                if cand.verify(key):
                    old_prior = self._prior_roots.get(key)
                    if old_prior is not None:
                        self._verified_roots.pop(old_prior[0], None)
                    self._prior_roots[key] = (raw_pair, cand)
                    self._verified_roots[raw_pair] = cand
                    prior_seq[key] = seq_no
                    break
                _remember_bad(self._bad_roots, raw_pair)
        equivocators = set(self._equivocators)
        coordinator = QuorumCoordinator(self.committee, self.descriptors, chain_id=self.chain_id,
                                        epoch=self.epoch)
        coordinator.begin_step(step)
        vote_tally = {}
        for voter_key, (cp, vote) in votes_at_step.items():
            if voter_key not in equivocators:
                with contextlib.suppress(ValueError):
                    coordinator.submit_vote(cp, vote, _authenticated=True)
                    vote_tally[cp] = vote_tally.get(cp, 0) + 1
        local_leaves = {mid: core.markets[mid].state.leaf for mid in MARKET_IDS}
        if local_anchors is None:
            local_anchors = {mid: core.markets[mid].anchor() for mid in MARKET_IDS}
        honest_floor = COMMITTEE_SIZE - THRESHOLD
        rejections = []
        accepted_seqs = {}
        for rank in range(COMMITTEE_SIZE):
            index = coordinator.leader(rank)
            key = self.committee[index - 1]
            prop = proposals_at_step.get(key)
            coalesce_hint = (prop is not None
                             and vote_tally.get(prop.checkpoint, 0) > honest_floor)
            if rank > max_rank and not coalesce_hint:
                continue
            if key in equivocators:
                rejections.append(f"signer {index} equivocated")
                continue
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
                    max_premium_e8=self.max_premium_e8,
                    max_funding_rate_e8=self.max_funding_rate_e8,
                    max_spread_bps=self.max_spread_bps,
                    unusable=unusable, dividend_opens=dividend_opens,
                    _authenticated=True,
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

    def _refreshed_local_anchors(self, core, pending, cert_cp):
        """Reconcile local verification anchors when `cert_checkpoint` refreshes in Phase 2."""
        anchors = {mid: core.markets[mid].anchor() for mid in MARKET_IDS}
        if cert_cp is None:
            return anchors
        prev_by_id = {a.market_id: a for a in cert_cp.anchors}
        roll_map = {mid: (sec, cyc) for mid, sec, cyc in pending.roll_targets}
        div_set = frozenset(pending.dividend_opens)
        accrues = cert_cp.step == core.step - 60
        for mid in MARKET_IDS:
            priced = core.markets[mid]
            leaf = priced.state.leaf
            prev_a = prev_by_id[mid]
            if leaf.flags != SESSION_OPEN:
                anchors[mid] = prev_a
                continue
            cur = anchors[mid]
            if accrues:
                if CATALOG[mid].roll_seconds:
                    sec, cyc = roll_map.get(mid, (cur.roll_seconds, cur.cycle))
                    with contextlib.suppress(ValueError):
                        dr = roll_delta(prev_a, sec, cycle=cyc)
                        idx = futures_index(*priced.legs, sec)
                        fund = prev_a.i_fund + base_funding(idx, cur.premium_e8) + dr * Q32
                        anchors[mid] = replace(cur, i_fund=fund, roll_seconds=sec, cycle=cyc)
                elif mid in div_set:
                    anchors[mid] = replace(cur, i_fund=prev_a.i_fund)
                else:
                    cp_e8 = min(2_000_000, max(-2_000_000, cur.premium_e8))
                    idx = max(1, round_half_away(leaf.mark * E8, E8 + cp_e8))
                    fund = prev_a.i_fund + base_funding(idx, cur.premium_e8)
                    anchors[mid] = replace(cur, i_fund=fund)
            else:
                sec, cyc = prev_a.roll_seconds, prev_a.cycle
                handoff_target = (priced.state.cycle == prev_a.cycle + 1
                                  or (mid in roll_map and roll_map[mid][1] == prev_a.cycle + 1))
                if CATALOG[mid].roll_seconds and handoff_target and prev_a.roll_seconds == ROLL_SECONDS:
                    sec, cyc = 0, prev_a.cycle + 1
                anchors[mid] = replace(cur, i_fund=prev_a.i_fund, roll_seconds=sec, cycle=cyc)
        return anchors

    def _vote_pending(self, core, now, errors, *, first_pass):
        """Run Phase 2 on `core.pending`; return (vote_line or None, pending_changed)."""
        pending = core.pending
        if pending is None or core.voted_step >= core.step:
            return None, False
        if self.max_age and now - core.step > self.max_age:
            return None, False
        pending_changed = self._normalize_core(core)
        pending = core.pending
        if pending.published_at is None:
            pending = replace(pending, published_at=now)
            core.pending = pending
            pending_changed = True
        if (pending.cert_checkpoint is None
                and self._valid_checkpoint(core.cert_checkpoint)
                and core.cert_step <= core.cert_checkpoint.step <= core.step - 60):
            pending = replace(pending, cert_checkpoint=core.cert_checkpoint, cert_required=False)
            core.pending = pending
            pending_changed = True
        min_cert_step = max(MIN_TIME, core.cert_step)
        if pending.cert_checkpoint is not None:
            min_cert_step = max(min_cert_step, pending.cert_checkpoint.step + 60)
        refreshed = (None if min_cert_step > core.step - 60
                     else self._certificate(core.step, errors, min_step=min_cert_step))
        if refreshed is not None:
            new_cp = refreshed.checkpoint
            old_cp = pending.cert_checkpoint
            if new_cp.step >= core.cert_step and (old_cp is None or new_cp.step > old_cp.step):
                pending = replace(pending, cert_checkpoint=new_cp, cert_required=False)
                core.pending = pending
                pending_changed = True
                core.cert_step = new_cp.step
                core.cert_checkpoint = new_cp
                for a in new_cp.anchors:
                    p = core.markets.get(a.market_id)
                    if p is not None:
                        core.markets[a.market_id] = _sync_certified_priced(p, a)
        elif pending_changed and pending.cert_checkpoint is not None:
            for a in pending.cert_checkpoint.anchors:
                p = core.markets.get(a.market_id)
                if p is not None:
                    core.markets[a.market_id] = _sync_certified_priced(p, a)
        if (pending.cert_required and pending.cert_checkpoint is None) or (
                pending.cert_checkpoint is not None
                and pending.cert_checkpoint.step < core.cert_step):
            errors.setdefault(
                "certs",
                f"ValueError: missing certified checkpoint at or after step {core.cert_step}",
            )
            return None, pending_changed
        self._advance_peer_cache(core.step)
        own_openings = self._verified_openings.get((core.step, pending.attestation.markets_root))
        if own_openings is None:
            own_leaves = [core.markets[mid].state.leaf for mid in MARKET_IDS]
            own_tree = MarketTree(own_leaves)
            own_openings = {leaf.market_id: (leaf, own_tree.proof(leaf.market_id))
                            for leaf in own_leaves}
        local_anchors = self._refreshed_local_anchors(core, pending, pending.cert_checkpoint)
        chosen = self._choose_proposal(
            core, core.step, now, errors,
            own=(pending.proposal, pending.attestation, own_openings),
            cert_cp=pending.cert_checkpoint,
            unusable=pending.unusable,
            dividend_opens=pending.dividend_opens,
            published_at=pending.published_at,
            first_pass=first_pass,
            local_anchors=local_anchors,
        )
        if chosen is None:
            return None, pending_changed
        vote = chosen.checkpoint.sign(self._secret, os.urandom(32))
        core.voted_step = core.step
        core.pending = None
        return compact_json(vote_record(chosen.checkpoint, vote)), True

    def _phase1(self, core, now, errors):
        """Sign Phase 1 (or the full standalone round) into `core`, before any peer reads."""
        found = self._snapshot(now, core.step)
        if found is None:
            return None
        step, observed = found
        self._normalize_core(core)
        old_pending = core.pending
        cert = self._certificate(step, errors, min_step=max(MIN_TIME, core.cert_step))
        if cert is not None and cert.checkpoint.step < core.cert_step:
            cert = None
        fallback_cp = (core.cert_checkpoint
                       if (self._valid_checkpoint(core.cert_checkpoint)
                           and core.cert_step <= core.cert_checkpoint.step <= step - 60)
                       else None)
        cert_cp = cert.checkpoint if cert is not None else fallback_cp
        prev_by_id = (None if cert_cp is None
                      else {a.market_id: a for a in cert_cp.anchors})
        quorum = dict(committee=self.committee, chain_id=self.chain_id, epoch=self.epoch,
                      market_ids=MARKET_IDS)
        unusable = []
        dividend_opens = []
        roll_targets = []
        for descriptor, market in zip(self.descriptors, CATALOG):
            mid = market.market_id
            prior = core.markets.get(mid)
            if cert is None and prev_by_id is not None and prior is not None:
                prior = _sync_certified_priced(prior, prev_by_id[mid])
            obs = observed.get(market.symbol)
            priced, reason = advance_market(
                prior, descriptor, obs, step,
                cert=cert, quorum=quorum, flat_samples=self.source.flat_samples)
            if cert is None and prev_by_id is not None and priced.state.leaf.flags != SESSION_OPEN:
                priced = _sync_certified_priced(priced, prev_by_id[mid])
            core.markets[mid] = priced
            if reason is not None:
                errors[market.symbol] = f"unusable observation: {reason}"
                unusable.append(mid)
            else:
                if (priced.state.leaf.flags == SESSION_OPEN
                        and ((isinstance(obs, dict) and obs.get("dividend") is not None)
                             or (prior is not None and prior.state.pending_dividend))):
                    dividend_opens.append(mid)
                if (market.roll_seconds and priced.state.leaf.flags == SESSION_OPEN
                        and isinstance(obs, dict)):
                    raw_sec = obs.get("open_seconds", priced.state.roll_seconds)
                    raw_cyc = obs.get("cycle", priced.state.cycle)
                    if type(raw_sec) is int and type(raw_cyc) is int and 0 <= raw_cyc < 2**32:
                        clamped = min(ROLL_SECONDS, max(0, raw_sec))
                        roll_targets.append((mid, clamped, raw_cyc))
        if len(unusable) == len(CATALOG):
            raise RoundRefused("the snapshot has no usable observation of any market")
        if cert is not None and cert.checkpoint.step >= core.cert_step:
            core.cert_step = cert.checkpoint.step
            core.cert_checkpoint = cert.checkpoint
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
        cert_required = (old_pending is not None and old_pending.cert_required
                         and cert_cp is None)
        core.pending = PendingRound(attestation, proposal, cert_cp, tuple(unusable),
                                    tuple(dividend_opens), published_at=None,
                                    roll_targets=tuple(roll_targets),
                                    cert_required=cert_required)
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
        phase1_signed = False
        voted_now = False
        if blocked:
            errors["events"] = blocked               # a coin it names may be the one to sign
        else:
            lines["beacon"] = self._rotate(core, now)
            has_pending = (self.peers is not None and core.pending is not None
                           and core.voted_step < core.step)
            tried_phase1 = False
            p1_errors = {}
            if has_pending and now + CLOCK_TOLERANCE >= core.step + 60:
                tried_phase1 = True
                trial_p1 = copy.deepcopy(core)
                try:
                    p1_line = self._phase1(trial_p1, now, p1_errors)
                except (RoundRefused, PoolExhausted) as e:
                    p1_errors["round"] = str(e)
                    p1_line = None
                if p1_line is not None:
                    lines["rounds"].append(p1_line)
                    core = trial_p1
                    phase1_signed = True
                    errors.update(p1_errors)
                    has_pending = False
            if has_pending:
                trial = copy.deepcopy(core)
                vote_errors = {}
                vote_line, pending_changed = self._vote_pending(
                    trial, now, vote_errors, first_pass=False)
                if vote_line is not None:
                    lines["rounds"].append(vote_line)
                    core = trial
                    voted_now = True
                    errors.update(vote_errors)
                else:
                    if pending_changed:
                        core = trial
                        changed = True
                    if tried_phase1:
                        errors.update(vote_errors)
                        errors.update(p1_errors)
                    else:
                        trial2 = copy.deepcopy(core)
                        try:
                            p1_line = self._phase1(trial2, now, errors)
                        except (RoundRefused, PoolExhausted) as e:
                            errors.update(vote_errors)
                            errors["round"] = str(e)
                            p1_line = None
                        if p1_line is None:
                            if "round" not in errors:
                                errors.update(vote_errors)
                        else:
                            lines["rounds"].append(p1_line)
                            core = trial2
                            phase1_signed = True
            elif not phase1_signed:
                trial = copy.deepcopy(core)
                try:
                    p1_line = self._phase1(trial, now, errors)
                    if p1_line is not None:
                        lines["rounds"].append(p1_line)
                        core = trial
                        phase1_signed = True
                except (RoundRefused, PoolExhausted) as e:
                    errors["round"] = str(e)
        if changed or lines["rounds"] or lines["beacon"]:
            core.pool.prune(core.moves)
            self.journal.commit({"bound": self._bound(), "core": core.dump()}, lines)
            self.core = core
            self._mark()
            self.journal.flush()
        if phase1_signed and self.peers is not None and self.core.pending is not None:
            published_at = int(self.clock())
            trial_v = copy.deepcopy(self.core)
            trial_v.pending = replace(trial_v.pending, published_at=published_at)
            vote_line, _ = self._vote_pending(
                trial_v, published_at, errors, first_pass=True)
            v_lines = {"rounds": [vote_line] if vote_line is not None else [], "beacon": []}
            self.journal.commit({"bound": self._bound(), "core": trial_v.dump()}, v_lines)
            self.core = trial_v
            self._mark()
            self.journal.flush()
            if vote_line is not None:
                voted_now = True
        self._report(errors)
        return 1 if (phase1_signed or voted_now) else 0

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
