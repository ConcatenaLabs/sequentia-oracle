# Copyright (c) 2027 The Sequentia developers
# Distributed under the MIT software license.
"""The format-3 watcher: reads seven signers' logs, assembles 5-of-7 bundles
and step certificates, and builds the bond slash for every equivocation.

A log is a local path or an http(s) URL holding the lines `perp_signer` writes.
Only signed bytes count: a root or a vote is its key's whichever log it came
from, and a log can vouch for openings of its own signer alone.

Everything found is appended to five logs beside the state file, which commits
them (`perp_signer.Journal`), so a restart repeats no record and no slash:

    bundles, certs      what consumers and the signers read
    conflicts, slashes  the evidence, and a transaction for each bonded coin
    evidence            every signed message, or those of the last `retain_days`

It sends nothing and reads no chain. Three hooks of `PerpWatcher` are where a
node plugs in, all optional:

    find_coins(bond)     the bond's unspent coins. Without it, the coins that
                         the config lists under the bond.
    live_beacon(i, att)  signer i's beacon program on chain now, or None to
                         refuse the observation. Without it, the program the
                         attestation names is believed and the bundle says
                         `"beacons_checked": false`.
    broadcast(slash)     send one slash and return its txid. It is called again
                         each round until it succeeds, so it must accept a
                         transaction the chain already has.
"""

import hashlib
import json
import os
import stat
import sys
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor

from . import attestation as A
from . import bond as B
from . import tx as T
from . import watcher as W
from .perp_catalog import CATALOG
from .perp_coordinator import ROOT, STEP, Equivocation, EquivocationDetector, QuorumCoordinator
from .perp_format3 import AttestationV3, check_bytes, check_int
from .perp_quorum import COMMITTEE_SIZE, THRESHOLD, Checkpoint, committee_digest
from .perp_signer import (ConfigError, Journal, _size, _unhex, compact_json, config_hex, config_number,
                          load_json_config, lock_file, openings_of, proposal_of, quorum_context,
                          refuse_unknown, root_of, run_rounds, vote_of)

CONFIG_KEYS = ("committee", "chain_id", "epoch", "seq_asset", "signers", "state", "output", "interval",
               "timeout", "max_bytes", "max_age", "retain_days", "pay_to", "fee_atoms", "seqc",
               "bond_source", "genesis")
SIGNER_KEYS = ("name", "logs", "bonds")
BOND_KEYS = ("asset", "notice", "receipt_cmr", "coins")
LOGS = ("bundles", "certs", "conflicts", "slashes", "evidence")
MAX_BYTES = 8 * 1024 * 1024
MAX_STEPS = 1440
MAX_TRIES = 3
MAX_CONFLICTS = 16
MAX_AHEAD = 120
PRUNE_EVERY = 6 * 3600


def say(msg):
    print(f"sequentia-oracle-perp-watcher: {msg}", file=sys.stderr, flush=True)


# ------------------------------------------------------------------ reading

def _http_range(opener, url, start, limit, deadline, timeout):
    """Up to `limit` bytes of `url` from byte `start`. Empty when the resource ends
    before `start`. Past byte 0 the server must honour Range: reading a growing
    log from its start each time would one day outlast the deadline."""
    request = urllib.request.Request(url, headers={"Range": f"bytes={start}-{start + limit - 1}"})
    try:
        response = opener.open(request, timeout=max(0.001, deadline - time.monotonic()))
    except urllib.error.HTTPError as e:
        if e.code == 416:
            return b""
        raise
    with response as r:
        status = getattr(r, "status", 200)
        if status == 206:
            if W._content_range_start(r.headers.get("Content-Range")) != start:
                raise ValueError(f"{url} answered another range than the one asked for")
        elif start:
            raise ValueError(f"{url} answered {status}, not 206, to a range from byte {start}: "
                             f"its server must honour Range")
        out = bytearray()
        read = getattr(r, "read1", r.read)
        while len(out) < limit:
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError(f"{url} exceeded {timeout:g}s")
            W._set_response_timeout(r, left)
            chunk = read(W.CHUNK_BYTES)
            if not chunk:
                break
            out += chunk
        return bytes(out[:limit])


def _within(timeout, source, work, stop=lambda: None):
    """`work(deadline)` under a wall-clock bound that a stalled peer or disk
    cannot stretch. `stop` is called when it runs out."""
    deadline = time.monotonic() + timeout
    box = {}

    def run():
        try:
            box["ok"] = work(deadline)
        except BaseException as e:                   # noqa: BLE001 - raised below
            box["error"] = e

    worker = threading.Thread(target=run, daemon=True)
    worker.start()
    worker.join(timeout)
    if worker.is_alive():
        stop()
        raise TimeoutError(f"{source} exceeded {timeout:g}s")
    if "error" in box:
        raise box["error"]
    return box["ok"]


def _read_url(url, start, limit, timeout):
    sockets = []
    opener = W._build_tracked_opener(sockets)
    return _within(timeout, url, lambda deadline: _http_range(opener, url, start, limit, deadline, timeout),
                   lambda: W._close_sockets(sockets))


_reading_lock = threading.Lock()
_reading = set()                                     # paths whose reader has not returned


def _read_path(path, start, limit, timeout):
    key, ran = os.path.abspath(path), []

    def work(deadline):
        # O_NONBLOCK, so that opening a FIFO returns and the check refuses it.
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise ValueError(f"{path} is not a regular file")
            out = bytearray()
            while len(out) < limit:
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"{path} exceeded {timeout:g}s")
                chunk = os.pread(fd, min(W.CHUNK_BYTES, limit - len(out)), start + len(out))
                if not chunk:
                    break
                out += chunk
            return bytes(out)
        finally:
            os.close(fd)

    def release():
        with _reading_lock:
            _reading.discard(key)

    def guarded(deadline):
        ran.append(True)
        try:
            return work(deadline)
        finally:
            release()

    # A stalled disk keeps its one reader: another would only hang beside it.
    with _reading_lock:
        if key in _reading:
            raise TimeoutError(f"{path} previous read still blocked")
        _reading.add(key)
    try:
        return _within(timeout, path, guarded)
    except RuntimeError:
        if not ran:                                  # the thread itself could not start
            release()
        raise


def read_new(source, cursor, *, max_bytes=MAX_BYTES, timeout=W.DEFAULT_TIMEOUT):
    """(complete new lines, next cursor) of an append-only log.

    A cursor is {"offset", "inside"}: the bytes consumed, and whether they end
    inside a line too long to hold, whose rest is skipped. The byte before the
    offset is read again: if the log is shorter than it was, or that byte ends a
    line where it did not or no longer does, the log was replaced and is read
    from its start."""
    read = _read_url if source.startswith(("http://", "https://")) else _read_path
    offset, inside = cursor.get("offset", 0), cursor.get("inside", False)
    if offset:
        data = read(source, offset - 1, max_bytes + 1, timeout)
        if not data or (data[:1] == b"\n") == inside:
            offset, inside = 0, False
        data = data[1:]
    if not offset:
        data = read(source, 0, max_bytes, timeout)
    end = data.rfind(b"\n") + 1
    if not end:
        if len(data) >= max_bytes:
            return [], {"offset": offset + len(data), "inside": True}
        return [], {"offset": offset, "inside": inside}
    lines = data[:end].split(b"\n")[:-1]
    return lines[1:] if inside else lines, {"offset": offset + end, "inside": False}


# ----------------------------------------------------------------- the bond

# sequentia-contracts templates/seqdex_oracle_bond_2, as its descriptor seals it.
TEMPLATE = "seqdex/oracle-bond-v2"
TEMPLATE_HASH = "5aa0802f593ce4ae10fd74319d8c4f27519c4809d3797b8bf0345f156ad9c7e8"
CMR = "a784e8cde1b0f480c5109eb7d7800127a3f0515110a7d6390146851b91c719a8"
SOURCE_SHA256 = "df14fa5d58be6a836e47ce14d11e57bc05a8cd924566f10dfad6b4f2c4667dc8"
SIMPLICITY_LEAF = 0xBE
MAX_ROWS = 25
ROW_BYTES = 50
_ROOT_T = "(u32, u256, u64, u256, Signature)"
_VOTE_T = "(u64, u16, [Option<(u256, u128, u16)>; 25], Signature)"
_PLEDGE_T = ("(u256, (u256, u32), u64, (u256, u32), (u256, u256), List<u8, 64>, u256, (u32, u32), "
             "u64, u256, u256, [u256; 7])")
_SEIZURE_T = (f"(u32, {_PLEDGE_T}, (u256, u64, u8, u8, u8, u256), (u8, u32, u32, "
              "Either<(u256, u256, u256, u256, u32), ((u256, u32), u64, u256, u32)>, Option<u256>, "
              "Option<u256>), Signature)")
PATH_T = (f"Either<Either<Signature, (u256, Signature)>, Either<({_ROOT_T}, {_ROOT_T}), "
          f"Either<(u256, u256, u32, {_VOTE_T}, {_VOTE_T}), {_SEIZURE_T}>>>")


class PerpBond:
    """One signer's bond terms under oracle-bond-v2, and the scripts they give."""

    def __init__(self, key, asset, notice, receipt_cmr):
        check_bytes("bond key", key)
        check_bytes("receipt_cmr", receipt_cmr)
        self.key, self.receipt_cmr = key, receipt_cmr
        self.asset = A.asset_to_display(A.asset_from_display(asset))
        B.notice_seconds(notice)                     # a lock counted in time, or refused
        self.notice = notice

    def _tree(self, state):
        if state not in (B.BONDED, B.NOTICED):
            raise ValueError("a bond's state is 0 or 1")
        data = (self.key + A.asset_from_display(self.asset) + self.notice.to_bytes(4, "big")
                + self.receipt_cmr + bytes([state]))
        leaf = A.tagged_hash("TapLeaf/elements", bytes([SIMPLICITY_LEAF, 32]) + bytes.fromhex(CMR))
        terms = A.tagged_hash("TapData", data)
        root = A.tagged_hash("TapBranch/elements", min(leaf, terms) + max(leaf, terms))
        tweak = int.from_bytes(A.tagged_hash("TapTweak/elements", A.NUMS + root), "big")
        x, y = A._add(A._lift_x(int.from_bytes(A.NUMS, "big")), A._mul(A.G, tweak))
        return x.to_bytes(32, "big"), bytes([SIMPLICITY_LEAF | y & 1]) + A.NUMS + terms

    def spk(self, state):
        """The script in hex, which `bond.coins` also reads."""
        return "5120" + self._tree(state)[0].hex()

    def control_block(self, state):
        return self._tree(state)[1]

    def witness(self, state, path):
        """The program's six witness values, as `seqc run` takes them."""
        return {"ORACLE": {"value": "0x" + self.key.hex(), "type": "Pubkey"},
                "BOND_ASSET": {"value": "0x" + A.asset_from_display(self.asset).hex(), "type": "u256"},
                "NOTICE": {"value": str(self.notice), "type": "u32"},
                "RECEIPT_CMR": {"value": "0x" + self.receipt_cmr.hex(), "type": "u256"},
                "STATE": {"value": str(state), "type": "u8"},
                "PATH": {"value": path, "type": PATH_T}}


def burn_least(amount):
    """floor(9,500 * c / 10,000), the least a slash of a coin of c burns."""
    return 19 * amount // 20


def _root_value(message, signature):
    a = AttestationV3.decode(message)
    return f"({a.time}, 0x{a.markets_root.hex()}, {a.seq_no}, 0x{a.beacon.hex()}, 0x{signature.hex()})"


def _vote_value(message, signature):
    cp = Checkpoint.decode(message)
    rows = [a.message() for a in cp.anchors]
    if any(len(r) != ROW_BYTES for r in rows):
        raise ValueError(f"a vote's anchor is u256, u128 and u16: {ROW_BYTES} bytes")
    values = [f"Some((0x{r[:32].hex()}, 0x{r[32:48].hex()}, 0x{r[48:].hex()}))" for r in rows]
    values += ["None"] * (MAX_ROWS - len(rows))
    return f"({cp.epoch}, {len(rows)}, [{', '.join(values)}], 0x{signature.hex()})"


def slash_path(evidence):
    """(descriptor path name, PATH witness value) for an equivocation."""
    if not evidence.verify() or evidence.kind not in (ROOT, STEP) or not evidence.bond_slashable:
        raise ValueError("the evidence does not slash an oracle-bond-v2 coin")
    if evidence.kind == ROOT:
        return "slash_f3_root", (f"Right(Left(({_root_value(*evidence.first)}, "
                                 f"{_root_value(*evidence.second)})))")
    cp = Checkpoint.decode(evidence.first[0])
    return "slash_qc", (f"Right(Right(Left((0x{cp.chain_id.hex()}, 0x{cp.committee_hash.hex()}, {cp.step}, "
                        f"{_vote_value(*evidence.first)}, {_vote_value(*evidence.second)}))))")


def compose_slash(bond, coin, evidence, pay_to, fee_atoms=0):
    """The slash of one bond coin, as a JSON object.

    The coin is input 0, so output 0 must burn: floor(95%) to OP_RETURN. Output
    1 pays the presenter the rest, less `fee_atoms` of the bond's asset in a fee
    output, which helps only where nodes take that asset for fees. A coin too
    small for the fee is slashed without one. With no fee the transaction needs
    one before it relays: the program signs over nothing else, so a wallet may
    add inputs and outputs after these.
    `witness` is unsatisfied until `satisfy` runs the program."""
    check_int("amount", coin["amount"], 1, 2**64 - 1)
    check_int("vout", coin["vout"], 0, 2**30 - 1)
    check_int("fee_atoms", fee_atoms, 0, 2**64 - 1)
    txid = _unhex(coin["txid"])
    check_bytes("txid", txid)
    if evidence.key != bond.key:
        raise ValueError("the evidence is against another key than the bond's")
    if not pay_to:
        raise ValueError("an empty script is a fee output, not a presenter")
    name, path = slash_path(evidence)
    amount, state = coin["amount"], coin.get("state", B.BONDED)
    burn = burn_least(amount)
    if amount - burn - fee_atoms < 1:
        fee_atoms = 0
    rest = amount - burn - fee_atoms
    if burn < 1 or rest < 1:
        raise ValueError(f"a coin of {amount} atoms cannot burn 95% and leave the presenter anything")
    tx = T.Tx(version=2)
    tx.vin = [T.TxIn(txid.hex(), coin["vout"])]
    tx.vout = [T.TxOut(bond.asset, burn, B.BURN_SCRIPT), T.TxOut(bond.asset, rest, pay_to)]
    if fee_atoms:
        tx.vout.append(T.TxOut(bond.asset, fee_atoms, b""))
    return {"kind": "slash", "template": TEMPLATE, "template_hash": TEMPLATE_HASH, "cmr": CMR,
            "path": name, "key": bond.key.hex(), "asset": bond.asset,
            "coin": {"txid": txid.hex(), "vout": coin["vout"], "amount": amount, "state": state},
            "burn": {"output": 0, "amount": burn, "script": B.BURN_SCRIPT.hex()},
            "presenter": {"output": 1, "amount": rest, "script": pay_to.hex()},
            "fee": fee_atoms, "input": 0, "tx": tx.serialize(witness=False).hex(), "txid": tx.txid(),
            "utxos": [T.txout_hex(bond.asset, amount, bytes.fromhex(bond.spk(state)))],
            "control_block": bond.control_block(state).hex(),
            "witness": bond.witness(state, path), "raw": None}


def satisfy(slash, seqc, source, genesis):
    """Run the bond program on the slash and fill in `raw`, the transaction with
    its witness. Raises ValueError if the program refuses it."""
    r = B.seqc(seqc, {"source": source, "witness": slash["witness"], "tx": slash["tx"],
                      "utxos": slash["utxos"], "index": slash["input"],
                      "control_block": slash["control_block"], "genesis": genesis, "prune": True})
    if r.get("cmr") != CMR:
        raise ValueError("seqc compiled the bond program to another root")
    if not r.get("executed"):
        raise ValueError(f"the bond program refuses this slash: {r.get('exec_error')}")
    tx = T.Tx.parse(slash["tx"])
    tx.vin[slash["input"]].witness = [bytes.fromhex(x) for x in (r["witness_hex"], r["program_hex"], CMR,
                                                                 slash["control_block"])]
    return dict(slash, raw=tx.hex())


def load_bond_source(path):
    """The bond program as `seqc expand` prints it, checked against its seal."""
    with open(path, "rb") as f:
        raw = f.read()
    if hashlib.sha256(raw).hexdigest() != SOURCE_SHA256:
        raise ConfigError(f"{path} is not the {TEMPLATE} program as `seqc expand` prints it")
    return raw.decode()


# ------------------------------------------------------------- the evidence

class EvidenceIndex(EquivocationDetector):
    """The detector, reporting what was new to it so that it can be kept."""

    def __init__(self, signers):
        super().__init__(signers)
        self.fresh = []

    def _observe(self, kind, key, message, signature):
        cached = self._messages.get((kind, key, message))
        if cached is not None and cached[1] == signature:
            return None
        found = super()._observe(kind, key, message, signature)
        if cached is None:
            self.fresh.append((kind, key, self._messages[kind, key, message][0], message, signature))
        return found

    def restore(self, rows, cutoff):
        """Take back messages that were verified before they were kept."""
        for kind, key, time_, message, signature in rows:
            self._messages[kind, key, message] = (time_, signature)
        self.forget_before(cutoff)

    def rows(self):
        return [(kind, key, time_, message, signature)
                for (kind, key, message), (time_, signature) in self._messages.items()]


def _evidence_line(kind, key, time_, message, signature):
    return compact_json([kind, key.hex(), time_, message.hex(), signature.hex()])


def _conflict(e, index):
    return {"kind": e.kind, "key": e.key.hex(), "signer": index, "slashable": e.bond_slashable,
            "slot": [x.hex() if isinstance(x, bytes) else x for x in e.slot],
            "first": [b.hex() for b in e.first], "second": [b.hex() for b in e.second]}


def _evidence_of(conflict):
    """The equivocation a conflict record holds."""
    slot = tuple(bytes.fromhex(x) if i in (1, 2) and isinstance(x, str) else x
                 for i, x in enumerate(conflict["slot"]))
    return Equivocation(conflict["kind"], bytes.fromhex(conflict["key"]), slot,
                        tuple(bytes.fromhex(x) for x in conflict["first"]),
                        tuple(bytes.fromhex(x) for x in conflict["second"]))


# -------------------------------------------------------------- the watcher

def load_config(path):
    return load_json_config(path, CONFIG_KEYS, ("committee", "chain_id", "epoch", "seq_asset", "signers",
                                                "state"))


class PerpWatcher:
    """Use as a context manager, or call open() and close()."""

    def __init__(self, cfg, *, find_coins=None, live_beacon=None, broadcast=None, clock=time.time):
        self.committee, self.chain_id, self.epoch, self.descriptors = quorum_context(cfg)
        self.committee_hash = committee_digest(self.committee)
        self.clock = clock
        self.find_coins = find_coins or self._listed_coins
        self.live_beacon = live_beacon
        self.broadcast = broadcast
        self.interval = config_number("interval", cfg.get("interval", 10), 0.1)
        self.timeout = config_number("timeout", cfg.get("timeout", W.DEFAULT_TIMEOUT), 0.1)
        self.max_age = config_number("max_age", cfg.get("max_age", 900))
        days = cfg.get("retain_days")                # None keeps all evidence; 0 is a window of 0
        self.retain = None if days is None else config_number("retain_days", days) * 86400
        try:
            self.max_bytes = cfg.get("max_bytes", MAX_BYTES)
            check_int("max_bytes", self.max_bytes, 1024, 2**30)
            self.fee_atoms = cfg.get("fee_atoms", 0)
            check_int("fee_atoms", self.fee_atoms, 0, 2**63 - 1)
            self.pay_to = _unhex(cfg["pay_to"]) if "pay_to" in cfg else None
        except ValueError as e:
            raise ConfigError(f"watcher config: {e}") from None
        self._read_signers(cfg["signers"])
        self.seqc = cfg.get("seqc")
        if self.seqc:
            if "bond_source" not in cfg or "genesis" not in cfg:
                raise ConfigError("`seqc` needs `bond_source` and `genesis`")
            self.bond_source = load_bond_source(cfg["bond_source"])
            self.genesis = config_hex("genesis", cfg["genesis"]).hex()
        self.state_path = cfg["state"]
        self.output = cfg.get("output") or os.path.dirname(os.path.abspath(self.state_path))
        self._lock = None
        self.errors = {}
        self._said = {}

    def _read_signers(self, signers):
        if not isinstance(signers, list) or len(signers) != COMMITTEE_SIZE:
            raise ConfigError("`signers` lists the seven signers in committee order")
        self.sources = {}                            # source -> signer index
        self.bonds = {}                              # key -> [(bond, listed coins)]
        for index, (key, s) in enumerate(zip(self.committee, signers), start=1):
            refuse_unknown(f"signer {index}", s, SIGNER_KEYS)
            logs = s.get("logs")
            if not isinstance(logs, list) or not logs or any(not isinstance(x, str) for x in logs):
                raise ConfigError(f"signer {index}: `logs` lists at least one path or URL")
            for source in logs:
                if source in self.sources:
                    raise ConfigError(f"{source} is listed twice")
                self.sources[source] = index
            self.bonds[key] = []
            for b in s.get("bonds", []):
                refuse_unknown(f"signer {index} bond", b, BOND_KEYS)
                try:
                    bond = PerpBond(key, b["asset"], B.notice_sequence(b["notice"]),
                                    config_hex("receipt_cmr", b["receipt_cmr"]))
                except (KeyError, ValueError, TypeError) as e:
                    raise ConfigError(f"signer {index}: bad bond ({type(e).__name__}: {e})") from None
                self.bonds[key].append((bond, b.get("coins", [])))
        if any(self.bonds.values()) and not self.pay_to:
            raise ConfigError("`pay_to`, the presenter's script in hex, is required to slash a bond")

    def _listed_coins(self, bond):
        return next(coins for b, coins in self.bonds[bond.key] if b is bond)

    # ------------------------------------------------------------ lifecycle

    def open(self):
        if self._lock is None:
            self._lock = lock_file(self.state_path + ".lock")
        try:
            self._load()
        except BaseException:
            self.close()
            raise
        return self

    def close(self):
        if self._lock is not None:
            os.close(self._lock)
            self._lock = None

    __enter__ = open

    def __exit__(self, *_):
        self.close()

    def _log_path(self, name, generation=0):
        suffix = f".{generation}" if name == "evidence" else ""
        return os.path.join(self.output, f"perp-{name}.log{suffix}")

    def _bound(self):
        return {"chain_id": self.chain_id.hex(), "committee": [k.hex() for k in self.committee]}

    def _load(self):
        os.makedirs(self.output, exist_ok=True)
        self.journal = Journal(self.state_path, {n: self._log_path(n) for n in LOGS}, derived=True)
        self.data = self.journal.load()
        if self.data is None:
            self.data = {"bound": self._bound(), "epoch": self.epoch, "cursors": {}, "latest": {}, "votes": {},
                         "certified": [], "vote_floor": 0, "bundle_time": 0, "conflicts": [], "slashes": {}, "generation": 0}
        elif self.data["bound"] != self._bound():
            raise ConfigError(f"{self.state_path} belongs to another chain or committee. Give this one a "
                              f"new `state` and `output`, and keep the old watcher running while its "
                              f"bonds stand")
        elif self.data["epoch"] != self.epoch:       # a pending vote counts only in its own epoch
            self.data.update(epoch=self.epoch, votes={})
        self.journal.logs["evidence"] = self._log_path("evidence", self.data["generation"])
        self.journal.flush()
        self.detector = EvidenceIndex(self.committee)
        self._restore_evidence()
        self.coordinator = self._coordinator()
        for index, record in self.data["latest"].items():
            self._observe(int(index), record)

    def _restore_evidence(self):
        rows = []
        if _size(self.journal.logs["evidence"]):
            with open(self.journal.logs["evidence"]) as f:
                for line in f:
                    kind, key, time_, message, signature = json.loads(line)
                    rows.append((kind, bytes.fromhex(key), time_, bytes.fromhex(message),
                                 bytes.fromhex(signature)))
        self.detector.restore(rows, self._cutoff())
        self._kept = len(rows)
        self._compact()

    def _cutoff(self):
        return 0 if self.retain is None else max(0, int(self.clock() - self.retain))

    def _compact(self):
        """Once most of the evidence log is forgotten, start a new one. The state
        file names the log in use, so a crash leaves one of the two, whole."""
        self._pruned_at = self.clock()
        rows = self.detector.rows()
        if len(rows) * 2 >= self._kept:
            return
        old = self.journal.logs["evidence"]
        self.data["generation"] += 1
        self.journal.replace_log("evidence", self._log_path("evidence", self.data["generation"]),
                                 "".join(_evidence_line(*row) + "\n" for row in rows))
        self.journal.commit(self.data, {})
        self._kept = len(rows)
        os.unlink(old)

    def _coordinator(self):
        return QuorumCoordinator(self.committee, self.descriptors, chain_id=self.chain_id, epoch=self.epoch)

    # ------------------------------------------------------------- ingesting

    def _read_sources(self):
        """[(source, lines)] of everything new, each source failing alone."""
        def read(source):
            cursor = self.data["cursors"].get(source, {})
            try:
                return read_new(source, cursor, max_bytes=self.max_bytes, timeout=self.timeout)
            except Exception as e:                   # noqa: BLE001 - reported
                self.errors[source] = f"cannot read: {type(e).__name__}: {e}"
                return [], cursor

        with ThreadPoolExecutor(COMMITTEE_SIZE) as pool:
            results = list(pool.map(read, self.sources))
        out = []
        for source, (lines, cursor) in zip(self.sources, results):
            if cursor != self.data["cursors"].get(source, {}):
                self.data["cursors"][source] = cursor
                self._dirty = True
            out.append((source, lines))
        return out

    def _take_root(self, record):
        root = root_of(record)
        self._found(self.detector.observe_root(root))
        return root

    def _take_proposal(self, record):
        self._found(self.detector.observe_proposal(proposal_of(record)))

    def _take_vote(self, record):
        checkpoint, vote = vote_of(record)
        before = len(self.detector.fresh)
        self._found(self.detector.observe_vote(checkpoint, vote))
        if len(self.detector.fresh) == before:
            return                                   # counted when it was first seen
        step = checkpoint.step
        if (checkpoint.chain_id == self.chain_id and checkpoint.committee_hash == self.committee_hash
                and checkpoint.epoch == self.epoch and self.data["vote_floor"] < step <= self._now + MAX_AHEAD
                and step not in self.data["certified"]
                and len(checkpoint.anchors) == len(self.descriptors)):
            self.data["votes"].setdefault(str(step), {}).setdefault(
                vote[0].hex(), [checkpoint.message().hex(), vote[1].hex()])

    def _found(self, evidence):
        if evidence is None:
            return
        index = self.committee.index(evidence.key) + 1
        conflict = _conflict(evidence, index)
        alike = [c for c in self.data["conflicts"] if all(c[k] == conflict[k] for k in ("kind", "key", "slashable"))]
        if any(c["slot"] == conflict["slot"] for c in alike) or len(alike) >= MAX_CONFLICTS:
            return                                   # one is enough to slash every coin
        self.data["conflicts"].append(conflict)
        self._lines["conflicts"].append(compact_json(conflict))
        say(f"EQUIVOCATION by signer {index} ({evidence.kind}, slot {conflict['slot']})"
            + ("" if evidence.bond_slashable else "; the bond does not cover this one"))

    def _ingest(self, source, lines, candidates):
        owner = self.sources[source]
        ignored = 0
        for line in lines:
            try:
                record = json.loads(line)
                if not isinstance(record, dict):
                    raise ValueError("a record is an object")
            except (ValueError, RecursionError):
                ignored += 1
                continue
            for present, take in (("message", self._take_root), ("proposal", self._take_proposal),
                                  ("checkpoint", self._take_vote)):
                if present not in record:
                    continue
                try:
                    root = take(record)
                except (ValueError, TypeError):
                    ignored += 1
                    continue
                if root is not None and root.key == self.committee[owner - 1]:
                    candidates.setdefault(owner, []).append((root.seq_no, len(candidates.get(owner, ())), record))
        if ignored:
            say(f"{source}: ignored {ignored} malformed, unsigned or foreign record(s)")

    def _observe(self, index, record):
        """Give the coordinator a signer's record. Whether it was accepted."""
        try:
            root = root_of(record)
            beacon = self.live_beacon(index, root) if self.live_beacon else root.beacon
            if beacon is None:
                raise ValueError("its beacon is not live")
            self.coordinator.observe(index, root, openings_of(record), beacon=beacon)
            return True
        except Exception as e:                       # noqa: BLE001 - live_beacon may be anyone's
            self.errors[f"signer {index}"] = f"observation refused: {type(e).__name__}: {e}"
            return False

    def _observe_newest(self, candidates):
        for index, found in candidates.items():
            last = self.data["latest"].get(str(index))
            floor = -1 if last is None else root_of(last).seq_no
            newer = sorted((c for c in found if c[0] > floor), key=lambda c: c[:2], reverse=True)
            for _, _, record in newer[:MAX_TRIES]:
                if self._observe(index, record):
                    self.data["latest"][str(index)] = {k: record[k] for k in ("message", "signature", "openings")}
                    self.errors.pop(f"signer {index}", None)
                    break

    # ------------------------------------------------------------ assembling

    def _certify(self, now):
        votes = self.data["votes"]
        for step in sorted(votes, key=int):
            tally = {}
            for key, (message, signature) in votes[step].items():
                tally.setdefault(message, []).append((bytes.fromhex(key), bytes.fromhex(signature)))
            message, group = max(tally.items(), key=lambda kv: len(kv[1]))
            if len(group) < THRESHOLD:
                continue
            checkpoint = Checkpoint.decode(bytes.fromhex(message))
            coordinator = self._coordinator()
            coordinator.begin_step(int(step))
            try:
                cert = [coordinator.submit_vote(checkpoint, vote) for vote in sorted(group)][-1]
            except ValueError as e:
                self.errors[f"step {step}"] = str(e)
                continue
            self._lines["certs"].append(compact_json({
                "kind": "cert", "step": int(step), "epoch": self.epoch, "cert": cert.encode().hex(),
                "signers": sorted(self.committee.index(k) + 1 for k, _ in cert.votes)}))
            self.data["certified"].append(int(step))
            del votes[step]
        # One certificate a minute for good: below the floor no vote counts again.
        floor = self.data["vote_floor"]
        if self.max_age:
            floor = max(floor, int(now - self.max_age))
        known = sorted({*map(int, votes), *self.data["certified"]})
        if len(known) > MAX_STEPS:
            floor = max(floor, known[-MAX_STEPS - 1])
        for step in [s for s in votes if int(s) <= floor]:
            del votes[step]
        self.data["certified"] = [s for s in self.data["certified"] if s > floor]
        self.data["vote_floor"] = floor

    def _bundle(self, now):
        """The freshest quorum, once per advance of its oldest observation."""
        floor = max(self.data["bundle_time"] + 1, int(now - self.max_age) if self.max_age else 0)
        bundle = self.coordinator.assemble(time_floor=floor)
        if bundle is None:
            return
        attestations = [obs.attestation for obs in bundle.observations]
        self.data["bundle_time"] = min(a.time for a in attestations)
        self._lines["bundles"].append(compact_json({
            "kind": "bundle", "epoch": self.epoch, "signers": list(bundle.indices),
            "time_min": self.data["bundle_time"], "time_max": max(a.time for a in attestations),
            "beacons_checked": self.live_beacon is not None,
            "attestations": [{"message": a.message().hex(), "signature": a.signature.hex(),
                              "seq_no": a.seq_no} for a in attestations],
            "slots": [{"signer": r, "beacon": beacon.hex(), "input": k, "output": out}
                      for r, beacon, k, out in bundle.beacon_slots()],
            "medians": [{"market_id": m.market_id, "symbol": CATALOG[m.market_id].symbol, "mark": m.mark,
                         "twap60": m.twap60, "i_fund": m.i_fund, "flags": m.flags}
                        for m in bundle.medians]}))

    def _slash(self):
        """A slash for every known coin of every faulty signer, each coin once."""
        faults = {}
        for c in self.data["conflicts"]:
            if c["slashable"]:
                faults.setdefault(bytes.fromhex(c["key"]), c)
        for key, conflict in faults.items():
            for bond, _ in self.bonds[key]:
                try:
                    coins = list(self.find_coins(bond))
                except Exception as e:               # noqa: BLE001 - a hook may fail
                    self.errors[f"coins of {key.hex()[:12]}"] = f"{type(e).__name__}: {e}"
                    continue
                for coin in coins:
                    name = "?"
                    try:
                        name = f"{coin['txid']}:{coin['vout']}"
                        if name in self.data["slashes"]:
                            continue
                        slash = compose_slash(bond, coin, _evidence_of(conflict), self.pay_to, self.fee_atoms)
                        if self.seqc:
                            slash = satisfy(slash, self.seqc, self.bond_source, self.genesis)
                    except (ValueError, KeyError, TypeError, OSError) as e:
                        self.errors[f"slash of {name}"] = f"{type(e).__name__}: {e}"
                        continue
                    self.data["slashes"][name] = dict(slash, sent=None)
                    self._lines["slashes"].append(compact_json(slash))
                    say(f"slash built for {name}: {slash['burn']['amount']} burned, "
                        f"{slash['presenter']['amount']} to the presenter")

    def _send(self):
        for name, slash in self.data["slashes"].items():
            if self.broadcast is None or slash["sent"]:
                continue
            try:
                slash["sent"] = str(self.broadcast({k: v for k, v in slash.items() if k != "sent"}))
            except Exception as e:                   # noqa: BLE001 - retried next round
                self.errors[f"broadcast of {name}"] = f"{type(e).__name__}: {e}"
                continue
            self.journal.commit(self.data, {})
            self.journal.flush()
            say(f"slashed {name} in {slash['sent']}")

    # ----------------------------------------------------------------- round

    def round(self):
        """Read, assemble, commit, then send. Returns how much of each was new.
        After an exception the watcher is as its state file has it."""
        try:
            return self._round()
        except Exception:
            self._load()
            raise

    def _round(self):
        self.journal.flush()
        now = self._now = self.clock()
        self.errors, self._dirty = {}, False
        self._lines = {name: [] for name in LOGS}
        self.detector.fresh = []
        candidates = {}
        for source, lines in self._read_sources():
            self._ingest(source, lines, candidates)
        self._observe_newest(candidates)
        self._certify(now)
        self._bundle(now)
        self._slash()
        self._lines["evidence"] = [_evidence_line(*row) for row in self.detector.fresh]
        self._kept += len(self._lines["evidence"])
        if self._dirty or any(self._lines.values()):
            self.journal.commit(self.data, self._lines)
            self.journal.flush()
        self._send()
        if self.retain is not None and now - self._pruned_at > PRUNE_EVERY:
            self.detector.forget_before(self._cutoff())
            self._compact()
        for name, e in self.errors.items():
            if name not in self._said:
                say(f"{name}: {e}")
        self._said = self.errors
        return {name: len(self._lines[name]) for name in LOGS if name != "evidence"}

    def run_forever(self, stop):
        run_rounds(self.round, self.interval, stop, say)
