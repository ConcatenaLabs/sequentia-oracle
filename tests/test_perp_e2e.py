#!/usr/bin/env python3
# Copyright (c) 2027 The Sequentia developers
# Distributed under the MIT software license.
"""End-to-end 5-of-7 Format 3 oracle committee across all 25 catalog markets."""

import ast
import contextlib
import copy
import io
import json
import os
import re
import shutil
import struct
import sys
import tempfile
import unittest
from dataclasses import replace
from fractions import Fraction
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from sequentia_oracle import attestation as A          # noqa: E402
from sequentia_oracle import bond as B                 # noqa: E402
from sequentia_oracle import perp_beacon_pool as U     # noqa: E402
from sequentia_oracle import perp_catalog as C         # noqa: E402
from sequentia_oracle import perp_coordinator as K     # noqa: E402
from sequentia_oracle import perp_feed as F            # noqa: E402
from sequentia_oracle import perp_format3 as P         # noqa: E402
from sequentia_oracle import perp_quorum as Q          # noqa: E402
from sequentia_oracle import perp_signer as S          # noqa: E402
from sequentia_oracle import perp_watcher as W         # noqa: E402
from sequentia_oracle import tx as T                   # noqa: E402

DEPLOY_DIR = ROOT / "deploy"
TESTNET_5OF7_CONFIG = DEPLOY_DIR / "perp-testnet-5of7.example.json"
WATCHER_EXAMPLE_CONFIG = DEPLOY_DIR / "perp-watcher.example.json"

T0 = 1_798_100_040
SECRETS = tuple(i.to_bytes(32, "big") for i in range(1, 8))
KEYS = tuple(A.xonly_pubkey(s) for s in SECRETS)
MARKET_IDS = tuple(m.market_id for m in C.CATALOG)

# Base prices in 10^-8 USD atoms across all 25 catalog markets:
# 8 Crypto (0..7), 10 Equities (8..17), 2 Indices (18..19), 5 Commodities (20..24).
SPOT_BASE_E8 = {
    0: 96_500 * F.E8,        # BTC-USD
    1: 3_450 * F.E8,         # ETH-USD
    2: 195 * F.E8,           # SOL-USD
    3: 12 * F.E8,            # SEQ-USD (chain-issued SEQ asset id)
    4: 240_000_000,          # XRP-USD ($2.40)
    5: 28 * F.E8,            # HYPE-USD
    6: 54 * F.E8,            # ZEC-USD
    7: 35_000_000,           # DOGE-USD ($0.35)
    8: 140 * F.E8,           # NVDA-USD
    9: 380 * F.E8,           # TSLA-USD
    10: 340 * F.E8,          # MSTR-USD
    11: 230 * F.E8,          # AAPL-USD
    12: 215 * F.E8,          # AMZN-USD
    13: 190 * F.E8,          # GOOGL-USD
    14: 610 * F.E8,          # META-USD
    15: 435 * F.E8,          # MSFT-USD
    16: 275 * F.E8,          # COIN-USD
    17: 48 * F.E8,           # HOOD-USD
    18: 6_050 * F.E8,        # SP500-USD
    19: 21_600 * F.E8,       # US100-USD
    20: 2_750 * F.E8,        # XAU-USD (spot metal)
    21: 32 * F.E8,           # XAG-USD (spot metal)
}
FUTURES_BASE_E8 = {
    22: (71 * F.E8, 73 * F.E8),            # WTI-USD (contango: F2 > F1)
    23: (76 * F.E8, 7_450_000_000),        # BRENT-USD (backwardation: F2 < F1)
    24: (435_000_000, 447_000_000),        # COPPER-USD (contango: F2 > F1)
}

# Per-signer deterministic feed spread offsets (in bps) and premium offsets (in 10^-8).
SIGNER_SPREAD_BPS = {1: -18, 2: -11, 3: -5, 4: 0, 5: 6, 6: 12, 7: 19}
SIGNER_PREMIUM_OFFSET_E8 = {1: -3_000, 2: -2_000, 3: -1_000, 4: 0, 5: 1_000, 6: 2_000, 7: 3_000}


def setUpModule():
    def refuse(*_):
        raise AssertionError("offline E2E suite must not open network sockets")

    patcher = mock.patch("socket.socket.connect", refuse)
    patcher.start()
    unittest.addModuleCleanup(patcher.stop)


def make_txid(tag, signer, serial):
    return f"{tag:04x}{signer:04x}{serial:056x}"


def read_jsonl(path):
    if not os.path.exists(path):
        return []
    with open(path) as f:
        return [json.loads(line) for line in f if line.strip()]


def append_jsonl(path, *rows):
    with open(path, "a") as f:
        for row in rows:
            f.write(json.dumps(row, sort_keys=True) + "\n")


class Clock:
    def __init__(self, now=T0):
        self._now = now

    @property
    def now(self):
        return self._now

    @now.setter
    def now(self, value):
        if value < self._now:
            raise AssertionError(f"clock stepped backwards from {self._now} to {value}")
        self._now = value

    def __call__(self):
        return self._now


class DynamicFeedSource:
    """Per-signer live 25-market snapshot source with 5-second TWAP sample windows."""

    flat_samples = False

    def __init__(self, clock, fn):
        self.clock = clock
        self.fn = fn

    def snapshot(self, now):
        step = int(self.clock.now) // 60 * 60
        return {"step": step, "markets": self.fn(step)}


def scale_bps(atoms, bps):
    return (atoms * (10_000 + bps)) // 10_000


def ramp_samples(prev_mark, cur_mark):
    """Eleven 5-second marks at [step-55, ..., step-5] ramping toward cur_mark."""
    return [prev_mark + ((cur_mark - prev_mark) * (k + 1)) // 12 for k in range(11)]


def _parse_simplicity_expr(expr):
    """Convert a SimplicityHL value expression (Some/None/Left/Right/0x...) into Python tuples."""
    py_expr = re.sub(r"0x([0-9a-fA-F]+)", lambda m: f'bytes.fromhex("{m.group(1)}")', expr)
    tree = ast.parse(py_expr, mode="eval")

    def eval_node(node):
        if isinstance(node, ast.Expression):
            return eval_node(node.body)
        if isinstance(node, ast.Constant):
            return node.value
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
            return -eval_node(node.operand)
        if isinstance(node, ast.Tuple):
            return tuple(eval_node(elt) for elt in node.elts)
        if isinstance(node, ast.List):
            return [eval_node(elt) for elt in node.elts]
        if isinstance(node, ast.Name):
            if node.id == "None":
                return None
            raise ValueError(f"unexpected identifier {node.id}")
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            tag = node.func.id
            if tag in ("Left", "Right", "Some") and len(node.args) == 1:
                return (tag, eval_node(node.args[0]))
            if tag == "bytes":
                raise ValueError("unexpected bytes() call")
        if (isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "bytes"
                and node.func.attr == "fromhex"
                and len(node.args) == 1):
            return bytes.fromhex(eval_node(node.args[0]))
        raise ValueError(f"unsupported AST node {ast.dump(node)}")

    return eval_node(tree)


class SimulatedChain:
    """Offline UTXO ledger for 7x64 staggered beacon pools and oracle-bond-v2 coins."""

    def __init__(self, *, pay_to_hex):
        self.pay_to = bytes.fromhex(pay_to_hex)
        self.beacon_utxos = {i: {} for i in range(1, 8)}   # signer -> {(txid, vout): program}
        self.retired_programs = {i: set() for i in range(1, 8)}
        self.rotation_cursors = {i: 0 for i in range(1, 8)}
        self.bond_utxos = {}                               # (txid, vout) -> dict
        self.slashed_txs = []
        self._tx_counter = 1

    def next_txid(self, tag, signer=0):
        self._tx_counter += 1
        return make_txid(tag, signer, self._tx_counter)

    def init_signer_beacons(self, signer_index, count=U.MIN_POOL, batches=U.BATCHES):
        """Fund `count` 1-atom beacon UTXOs at batch-specific programs (`nonce = c % batches`)."""
        key = KEYS[signer_index - 1]
        coins_cfg = []
        for c in range(count):
            outpoint = (make_txid(0xB000, signer_index, c), 0)
            nonce_hex = f"{(signer_index << 16) + (c % batches) + 1:064x}"
            program = A.beacon_program(key, bytes.fromhex(nonce_hex))
            self.beacon_utxos[signer_index][outpoint] = program
            coins_cfg.append({"txid": outpoint[0], "vout": outpoint[1], "nonce": nonce_hex})
        return coins_cfg

    def live_beacon(self, signer_index, attestation):
        """PerpWatcher hook: return the attested program only while an unspent coin sits at it."""
        live_programs = set(self.beacon_utxos[signer_index].values())
        return attestation.beacon if attestation.beacon in live_programs else None

    def process_rotations(self, signer_index, beacon_log_path, events_path):
        """Verify newly logged beacon batch rotations, move coins on chain, and emit events."""
        rows = read_jsonl(beacon_log_path)
        cursor = self.rotation_cursors[signer_index]
        new_rows = rows[cursor:]
        self.rotation_cursors[signer_index] = len(rows)
        key = KEYS[signer_index - 1]
        moved = 0
        for row in new_rows:
            if row.get("kind") != "rotation":
                raise AssertionError(f"unexpected beacon log entry: {row}")
            frm = bytes.fromhex(row["from"])
            to = bytes.fromhex(row["to"])
            nonce = bytes.fromhex(row["nonce"])
            sig = bytes.fromhex(row["signature"])
            if bytes.fromhex(row["key"]) != key:
                raise AssertionError("rotation record key mismatch")
            if A.beacon_program(key, nonce) != to:
                raise AssertionError("rotation destination program does not match nonce")
            if not A.rotation_verify(key, frm, to, sig):
                raise AssertionError("invalid BIP-340 beacon rotation signature")
            if to in self.retired_programs[signer_index]:
                raise AssertionError("beacon rotation revisited a retired program")
            rot_txid = self.next_txid(0xB100, signer_index)
            events = []
            for idx, (txid_s, vout) in enumerate(row["coins"]):
                outpoint = (txid_s, vout)
                cur_prog = self.beacon_utxos[signer_index].pop(outpoint, None)
                if cur_prog != frm:
                    raise AssertionError(
                        f"signer {signer_index} rotation coin {outpoint} at {cur_prog}, expected {frm}"
                    )
                new_outpoint = (rot_txid, 2 * idx)
                self.beacon_utxos[signer_index][new_outpoint] = to
                events.append({
                    "event": "rotated",
                    "txid": txid_s,
                    "vout": vout,
                    "new_txid": rot_txid,
                    "input_index": idx,
                    "program": row["to"],
                })
                moved += 1
            if frm not in self.beacon_utxos[signer_index].values():
                self.retired_programs[signer_index].add(frm)
            append_jsonl(events_path, *events)
        return moved

    def settle_bundle_cospend(self, bundle_record, signer_logs, events_paths):
        """Co-spend the 5 bundle beacon slots at inputs 1..5 into recreated outputs 2,4,6,8,10."""
        cospend_txid = self.next_txid(0xC050, 0)
        slots = bundle_record["slots"]
        attestations = bundle_record["attestations"]
        if len(slots) != Q.THRESHOLD or len(attestations) != Q.THRESHOLD:
            raise AssertionError("expected 5-of-7 bundle slots and attestations")
        for slot, att_rec in zip(slots, attestations, strict=True):
            r = slot["signer"]
            k = slot["input"]
            out_idx = slot["output"]
            if out_idx != 2 * k:
                raise AssertionError(f"expected output 2*k={2 * k}, got {out_idx}")
            seq_no = att_rec["seq_no"]
            round_rec = next(
                rec for rec in signer_logs[r]
                if "beacon_coin" in rec and rec.get("seq_no") == seq_no
            )
            coin = round_rec["beacon_coin"]
            outpoint = (coin["txid"], coin["vout"])
            expected_prog = bytes.fromhex(slot["beacon"])
            cur_prog = self.beacon_utxos[r].pop(outpoint, None)
            if cur_prog != expected_prog:
                raise AssertionError(f"signer {r} leased beacon coin {outpoint} not live at {expected_prog.hex()}")
            self.beacon_utxos[r][(cospend_txid, out_idx)] = expected_prog
            append_jsonl(events_paths[r], {
                "event": "recreated",
                "txid": outpoint[0],
                "vout": outpoint[1],
                "new_txid": cospend_txid,
                "input_index": k,
            })
        return cospend_txid

    def add_bond_coin(self, bond, *, amount, state=B.BONDED, signer_index=0):
        txid_s = self.next_txid(0xD000, signer_index)
        vout = signer_index % 3
        coin = {
            "txid": txid_s,
            "vout": vout,
            "amount": amount,
            "state": state,
            "asset": bond.asset,
            "key": bond.key,
            "notice": bond.notice,
            "receipt_cmr": bond.receipt_cmr,
            "spk": bond.spk(state),
            "control_block": bond.control_block(state).hex(),
        }
        self.bond_utxos[(txid_s, vout)] = coin
        return {"txid": txid_s, "vout": vout, "amount": amount, "state": state}

    def find_coins(self, bond):
        """PerpWatcher hook: return all unspent coins matching `bond`'s terms."""
        found = []
        for (txid_s, vout), coin in sorted(self.bond_utxos.items()):
            if (coin["key"] == bond.key
                    and coin["asset"] == bond.asset
                    and coin["notice"] == bond.notice
                    and coin["receipt_cmr"] == bond.receipt_cmr):
                found.append({
                    "txid": txid_s,
                    "vout": vout,
                    "amount": coin["amount"],
                    "state": coin["state"],
                })
        return found

    def verify_slash_covenant(self, slash):
        """Simulate `seqdex/oracle-bond-v2` covenant checks offline in Python (transaction layout,
        Taproot tree, 95% OP_RETURN burn, and witness PATH predicates, without `seqc` Bit-Machine)."""
        if slash.get("template") != W.TEMPLATE or slash.get("template_hash") != W.TEMPLATE_HASH:
            raise ValueError("wrong oracle-bond-v2 template metadata")
        if slash.get("cmr") != W.CMR:
            raise ValueError("wrong oracle-bond-v2 Simplicity CMR")
        tx = T.Tx.parse(slash["tx"])
        if tx.txid() != slash["txid"]:
            raise ValueError("slash txid disagrees with serialized unsigned transaction")
        if slash["input"] != 0 or len(tx.vin) < 1 or len(tx.vout) < 2:
            raise ValueError("expected bond input 0 and at least burn + presenter outputs")
        outpoint = (tx.vin[0].txid, tx.vin[0].vout)
        if outpoint != (slash["coin"]["txid"], slash["coin"]["vout"]):
            raise ValueError("tx input 0 disagrees with slash coin metadata")
        utxo = self.bond_utxos.get(outpoint)
        if utxo is None:
            raise ValueError(f"bond coin {outpoint} is missing or already spent")
        amount = utxo["amount"]
        state = utxo["state"]
        expected_utxo_hex = T.txout_hex(utxo["asset"], amount, bytes.fromhex(utxo["spk"]))
        if slash["utxos"] != [expected_utxo_hex]:
            raise ValueError("slash utxos entry disagrees with on-chain bond output")

        # Independently derive Taproot scriptPubKey and control block from NUMS, CMR, and TapData.
        oracle_key = utxo["key"]
        asset_internal = A.asset_from_display(utxo["asset"])
        terms_data = (oracle_key + asset_internal + utxo["notice"].to_bytes(4, "big")
                      + utxo["receipt_cmr"] + bytes([state]))
        simplicity_leaf = A.tagged_hash(
            "TapLeaf/elements", bytes([W.SIMPLICITY_LEAF, 32]) + bytes.fromhex(W.CMR)
        )
        terms_leaf = A.tagged_hash("TapData", terms_data)
        merkle_root = A.tagged_hash(
            "TapBranch/elements",
            min(simplicity_leaf, terms_leaf) + max(simplicity_leaf, terms_leaf),
        )
        tweak = int.from_bytes(A.tagged_hash("TapTweak/elements", A.NUMS + merkle_root), "big")
        out_x, out_y = A._add(A._lift_x(int.from_bytes(A.NUMS, "big")), A._mul(A.G, tweak))
        derived_spk = "5120" + out_x.to_bytes(32, "big").hex()
        derived_cb = (bytes([W.SIMPLICITY_LEAF | (out_y & 1)]) + A.NUMS + terms_leaf).hex()
        if derived_spk != utxo["spk"] or slash["control_block"] != derived_cb:
            raise ValueError("control block or Taproot output key failed independent derivation")

        # Verify 95% floor burn at output 0, presenter share at output 1, and asset conservation.
        min_burn = (9_500 * amount) // 10_000
        burn_out = tx.vout[0]
        pres_out = tx.vout[1]
        if (burn_out.asset != utxo["asset"]
                or burn_out.script != B.BURN_SCRIPT
                or burn_out.amount < min_burn):
            raise ValueError("output 0 fails oracle-bond-v2 95% OP_RETURN burn requirement")
        if pres_out.asset != utxo["asset"] or pres_out.script != self.pay_to or pres_out.amount < 1:
            raise ValueError("output 1 fails presenter script or positive share check")
        fee_total = 0
        if len(tx.vout) == 3:
            fee_out = tx.vout[2]
            if not fee_out.is_fee or fee_out.asset != utxo["asset"]:
                raise ValueError("output 2 must be an explicit fee output in the bond asset")
            fee_total = fee_out.amount
        elif len(tx.vout) > 3:
            raise ValueError("unexpected extra outputs on unsigned slash transaction")
        if burn_out.amount + pres_out.amount + fee_total != amount:
            raise ValueError("slash outputs do not conserve bond coin amount")

        # Verify all 6 witness bindings and evaluate the Simplicity PATH predicate.
        wit = slash["witness"]
        if (wit["ORACLE"]["value"] != "0x" + oracle_key.hex()
                or wit["BOND_ASSET"]["value"] != "0x" + asset_internal.hex()
                or wit["NOTICE"]["value"] != str(utxo["notice"])
                or wit["RECEIPT_CMR"]["value"] != "0x" + utxo["receipt_cmr"].hex()
                or wit["STATE"]["value"] != str(state)
                or wit["PATH"]["type"] != W.PATH_T):
            raise ValueError("witness parameters disagree with bond terms")

        parsed_path = _parse_simplicity_expr(wit["PATH"]["value"])
        if slash["path"] == "slash_f3_root":
            if (parsed_path[0] != "Right"
                    or parsed_path[1][0] != "Left"
                    or len(parsed_path[1][1]) != 2):
                raise ValueError("malformed slash_f3_root PATH branch")
            (t1, root1, seq1, b1, sig1), (t2, root2, seq2, b2, sig2) = parsed_path[1][1]
            if root1 == root2 or (t1 != t2 and seq1 != seq2):
                raise ValueError("slash_f3_root requires distinct roots at equal time or seq_no")
            att1 = P.AttestationV3(oracle_key, t1, root1, seq1, b1, sig1)
            att2 = P.AttestationV3(oracle_key, t2, root2, seq2, b2, sig2)
            if not att1.verify(oracle_key) or not att2.verify(oracle_key):
                raise ValueError("slash_f3_root BIP-340 signature verification failed")
        elif slash["path"] == "slash_qc":
            if (parsed_path[0] != "Right"
                    or parsed_path[1][0] != "Right"
                    or parsed_path[1][1][0] != "Left"
                    or len(parsed_path[1][1][1]) != 5):
                raise ValueError("malformed slash_qc PATH branch")
            chain_id, committee_hash, step, v1, v2 = parsed_path[1][1][1]
            raw_cps = []
            sigs = []
            for epoch_v, count_v, cells, sig_v in (v1, v2):
                if len(cells) != W.MAX_ROWS or not (1 <= count_v <= W.MAX_ROWS):
                    raise ValueError("invalid slash_qc anchor array length")
                row_blobs = []
                for idx, cell in enumerate(cells):
                    if idx < count_v:
                        if cell is None or cell[0] != "Some" or len(cell[1]) != 3:
                            raise ValueError("missing active anchor cell in slash_qc")
                        part_a, part_b, part_c = cell[1]
                        if (len(part_a), len(part_b), len(part_c)) != (32, 16, 2):
                            raise ValueError("wrong anchor cell byte widths")
                        row_blobs.append(part_a + part_b + part_c)
                    elif cell is not None:
                        raise ValueError("trailing slash_qc cells must be None")
                raw_cp = (struct.pack("<32s32sQIH", chain_id, committee_hash, epoch_v, step, count_v)
                          + b"".join(row_blobs))
                cp_obj = Q.Checkpoint.decode(raw_cp)
                if not A.schnorr_verify(oracle_key, cp_obj.digest(), sig_v):
                    raise ValueError("slash_qc BIP-340 vote signature verification failed")
                raw_cps.append(raw_cp)
                sigs.append(sig_v)
            if raw_cps[0] == raw_cps[1]:
                raise ValueError("slash_qc requires two distinct checkpoint messages")
        else:
            raise ValueError(f"unsupported slash path {slash['path']}")
        return tx

    def broadcast(self, slash):
        """PerpWatcher hook: validate the slash transaction against the covenant and spend coin."""
        tx = self.verify_slash_covenant(slash)
        outpoint = (tx.vin[0].txid, tx.vin[0].vout)
        del self.bond_utxos[outpoint]
        self.slashed_txs.append(slash)
        return tx.txid()


class CommitteeHarness(unittest.TestCase):
    """Shared 7-signer + watcher testbed derived from deploy/perp-testnet-5of7.example.json."""

    def setUp(self):
        self.base = tempfile.mkdtemp(prefix="perp-e2e-")
        self.addCleanup(shutil.rmtree, self.base)
        self.out_dir = os.path.join(self.base, "watcher-out")
        os.makedirs(self.out_dir)
        self.clock = Clock(T0)
        err = io.StringIO()
        redirect = contextlib.redirect_stderr(err)
        redirect.__enter__()
        self.addCleanup(redirect.__exit__, None, None, None)
        self.stderr = err

        self.signer_template = S.load_config(str(TESTNET_5OF7_CONFIG))
        self.watcher_template = W.load_config(str(WATCHER_EXAMPLE_CONFIG))
        _, self.chain_id, self.epoch, self.descriptors = S.quorum_context(self.signer_template)
        self.catalog_tree = P.MarketTree(self.descriptors)
        self.pay_to_hex = "0014" + "42" * 20
        self.bond_asset = "00" * 31 + "06"
        self.receipt_cmr = bytes.fromhex("99" * 32)
        self.chain = SimulatedChain(pay_to_hex=self.pay_to_hex)

        self.peer_logs = [self.signer_log_path(i) for i in range(1, 8)]
        self.events_paths = {i: os.path.join(self.base, f"signer-{i}", "beacon-events.log")
                             for i in range(1, 8)}
        self.beacon_logs = {i: os.path.join(self.base, f"signer-{i}", "perp-beacon.log")
                            for i in range(1, 8)}
        self.certs_path = os.path.join(self.out_dir, "perp-certs.log")
        self.beacon_coins_cfg = {}
        for i in range(1, 8):
            home = os.path.join(self.base, f"signer-{i}")
            os.makedirs(home, mode=0o700, exist_ok=True)
            keyfile = os.path.join(home, "oracle.key")
            with open(os.open(keyfile, os.O_WRONLY | os.O_CREAT, 0o600), "w") as f:
                f.write(SECRETS[i - 1].hex() + "\n")
            coins = self.chain.init_signer_beacons(
                i,
                count=U.MIN_POOL,
                batches=self.signer_template["beacon"]["batches"],
            )
            coins_path = os.path.join(home, "beacon-coins.json")
            Path(coins_path).write_text(json.dumps(coins))
            self.beacon_coins_cfg[i] = coins_path

    def signer_log_path(self, index):
        return os.path.join(self.base, f"signer-{index}", "perp-rounds.log")

    def signer_state_path(self, index):
        return os.path.join(self.base, f"signer-{index}", "state.json")

    def build_signer_config(self, index, **overrides):
        home = os.path.join(self.base, f"signer-{index}")
        cfg = copy.deepcopy(self.signer_template)
        cfg.update({
            "keyfile": os.path.join(home, "oracle.key"),
            "log": self.signer_log_path(index),
            "beacon_log": self.beacon_logs[index],
            "state": self.signer_state_path(index),
            "certs": self.certs_path,
            "peers": list(self.peer_logs),
        })
        beacon_overrides = overrides.pop("beacon", None)
        cfg["beacon"] = dict(
            cfg["beacon"],
            coins=self.beacon_coins_cfg[index],
            events=self.events_paths[index],
            start=T0,
        )
        if beacon_overrides is not None:
            cfg["beacon"].update(beacon_overrides)
        cfg.update(overrides)
        return cfg

    def open_signer(self, index, source, **overrides):
        cfg = self.build_signer_config(index, **overrides)
        signer = S.PerpSigner(cfg, source=source, clock=self.clock).open()
        self.addCleanup(signer.close)
        return signer

    def build_watcher_config(self, *, bonds_by_signer=None, **overrides):
        cfg = copy.deepcopy(self.watcher_template)
        signers_cfg = []
        for i in range(1, 8):
            entry = {"name": f"signer-{i}", "logs": [self.signer_log_path(i)]}
            if bonds_by_signer and bonds_by_signer.get(i):
                entry["bonds"] = bonds_by_signer[i]
            signers_cfg.append(entry)
        cfg.update({
            "signers": signers_cfg,
            "state": os.path.join(self.out_dir, "watcher-state.json"),
            "output": self.out_dir,
            "pay_to": self.pay_to_hex,
        })
        cfg.update(overrides)
        return cfg

    def open_watcher(self, *, bonds_by_signer=None, use_live_beacon=True, **overrides):
        cfg = self.build_watcher_config(bonds_by_signer=bonds_by_signer, **overrides)
        watcher = W.PerpWatcher(
            cfg,
            find_coins=self.chain.find_coins,
            live_beacon=self.chain.live_beacon if use_live_beacon else None,
            broadcast=self.chain.broadcast,
            clock=self.clock,
        ).open()
        self.addCleanup(watcher.close)
        return watcher

    def signer_records(self, index):
        return read_jsonl(self.signer_log_path(index))

    def watcher_records(self, name):
        return read_jsonl(os.path.join(self.out_dir, f"perp-{name}.log"))

    def confirm_all_rotations(self, signers_iter=range(1, 8)):
        total = 0
        for i in signers_iter:
            total += self.chain.process_rotations(i, self.beacon_logs[i], self.events_paths[i])
        return total

    def run_committee_minute(self, signers, watcher, step, *, online=range(1, 8),
                             settle_cospend=True):
        """Drive Phase 1 proposals, leader/fallback Phase 2 votes, beacon events, and watcher."""
        online = tuple(online)
        self.clock.now = step
        self.confirm_all_rotations(online)
        self.last_phase1_errors = {}
        for i in online:
            signers[i].tick()
            self.last_phase1_errors[i] = dict(signers[i].errors)
        self.confirm_all_rotations(online)

        # Determine how many leader_timeout intervals are needed for the highest-priority online
        # leader at `step` to unlock on every online follower.
        for rank in range(Q.COMMITTEE_SIZE):
            candidate = Q.slot_leader(step, rank, epoch=self.epoch)
            if candidate in online:
                needed_rank = rank
                break
        else:
            needed_rank = 0
        timeout = self.signer_template["leader_timeout"]
        if needed_rank > 0:
            # Before leader_timeout expires for `needed_rank`, fallback votes are withheld
            # and no QuorumStepCert can form for `step`.
            self.clock.now = step + needed_rank * timeout - 1
            for i in online:
                self.assertEqual(signers[i].tick(), 0)
                self.assertLess(signers[i].core.voted_step, step)
            self.confirm_all_rotations(online)
            pre_summary = watcher.round()
            self.assertEqual(pre_summary["certs"], 0)
        else:
            pre_summary = {"bundles": 0, "certs": 0, "conflicts": 0, "slashes": 0}

        wait_seconds = max(5, needed_rank * timeout)
        self.clock.now = step + wait_seconds
        for i in online:
            signers[i].tick()
        self.confirm_all_rotations(online)

        post_summary = watcher.round()
        if needed_rank > 0 and len(online) >= Q.THRESHOLD:
            self.assertEqual(post_summary["certs"], 1)
        summary = {k: pre_summary[k] + post_summary[k] for k in post_summary}
        if settle_cospend and summary["bundles"] > 0:
            latest_bundle = self.watcher_records("bundles")[-1]
            logs_map = {i: self.signer_records(i) for i in range(1, 8)}
            self.chain.settle_bundle_cospend(latest_bundle, logs_map, self.events_paths)
        return summary


class PerpFormat3EndToEnd(CommitteeHarness):
    def test_deploy_testnet_5of7_config_schema(self):
        raw_text = TESTNET_5OF7_CONFIG.read_text()
        parsed = json.loads(raw_text)
        cfg = S.load_config(str(TESTNET_5OF7_CONFIG))
        watcher_cfg = W.load_config(str(WATCHER_EXAMPLE_CONFIG))

        # Every non-comment top-level and nested key matches perp_signer's exact live schema.
        non_comment_top = {k for k in parsed if not k.startswith("_")}
        self.assertEqual(non_comment_top, set(S.CONFIG_KEYS))
        S.refuse_unknown("source", cfg["source"], S.SOURCE_KEYS[cfg["source"]["type"]])
        S.refuse_unknown("beacon", cfg["beacon"], S.BEACON_KEYS)
        self.assertIsInstance(S.build_source(cfg["source"], cfg["timeout"]), S.JsonSource)

        committee, chain_id, epoch, descs = S.quorum_context(cfg)
        w_committee, w_chain_id, w_epoch, w_descs = S.quorum_context(watcher_cfg)
        self.assertEqual((committee, chain_id, epoch, descs),
                         (w_committee, w_chain_id, w_epoch, w_descs))
        self.assertEqual(len(committee), Q.COMMITTEE_SIZE)
        self.assertEqual(len(descs), 25)
        self.assertEqual(len(cfg["peers"]), Q.COMMITTEE_SIZE)
        self.assertEqual(len(set(cfg["peers"])), Q.COMMITTEE_SIZE)
        self.assertEqual((cfg["beacon"]["batches"], cfg["beacon"]["tau_rot"]),
                         (U.BATCHES, U.TAU_ROT))
        self.assertEqual(cfg["leader_timeout"], S.LEADER_TIMEOUT)
        self.assertEqual(cfg["max_deviation_bps"], K.DEFAULT_MAX_DEVIATION_BPS)
        self.assertEqual(cfg["max_premium_e8"], K.DEFAULT_MAX_PREMIUM_E8)
        self.assertEqual(cfg["max_funding_rate_e8"], K.DEFAULT_MAX_FUNDING_RATE_E8)
        self.assertEqual(cfg["max_spread_bps"], K.DEFAULT_MAX_SPREAD_BPS)

        # Ensure keyfile points to an external file path and zero secret keys appear in committee/beacon/peers.
        self.assertTrue(cfg["keyfile"].startswith("/"))
        self.assertIsNone(re.fullmatch(r"[0-9a-fA-F]{64}", cfg["keyfile"]))
        non_id_fields = json.dumps({
            k: v for k, v in parsed.items() if k not in ("chain_id", "seq_asset")
        }).lower()
        for secret in SECRETS:
            self.assertNotIn(secret.hex(), non_id_fields)

        # Negative check: any invented top-level or nested key is rejected by load_config / PerpSigner.
        bad_path = os.path.join(self.base, "invented.json")
        Path(bad_path).write_text(json.dumps(dict(parsed, invented_key=1)))
        self.assertRaises(SystemExit, S.load_config, bad_path)
        bad_beacon = self.build_signer_config(1, beacon=dict(cfg["beacon"], pool_size=64))
        self.assertRaises(SystemExit, S.PerpSigner, bad_beacon, clock=self.clock)

    def test_full_25_market_5of7_committee_quorum_and_staggered_beacons(self):
        # Verify the 25-market catalog spans 8 Crypto, 10 Equities, 2 Indices, and 5 Commodities.
        by_cat = {}
        for m in C.CATALOG:
            group = "Commodity" if m.category in ("Metal", "Energy") else m.category
            by_cat.setdefault(group, []).append(m.market_id)
        self.assertEqual(by_cat, {
            "Crypto": list(range(0, 8)),
            "Equity": list(range(8, 18)),
            "Index": [18, 19],
            "Commodity": [20, 21, 22, 23, 24],
        })

        initial_programs = {
            i: set(self.chain.beacon_utxos[i].values()) for i in range(1, 8)
        }
        for i in range(1, 8):
            self.assertEqual(len(self.chain.beacon_utxos[i]), 64)
            self.assertEqual(len(initial_programs[i]), 6)

        def make_feed(signer_idx):
            bps = SIGNER_SPREAD_BPS[signer_idx]
            prem_off = SIGNER_PREMIUM_OFFSET_E8[signer_idx]

            def feed_for_step(step):
                minute_idx = (step - T0) // 60
                roll_s = 1_200 + 60 * minute_idx
                prev_roll_s = max(0, roll_s - 60)
                base_prem = 8_000 + 1_000 * minute_idx + prem_off
                # Run one 5s premium_ema step from asymmetric impact bid/ask around index.
                out = {}
                for m in C.CATALOG:
                    mid = m.market_id
                    if m.roll_seconds:
                        f1_0, f2_0 = FUTURES_BASE_E8[mid]
                        drift = 10_000 + 15 * minute_idx
                        prev_drift = 10_000 + 15 * max(0, minute_idx - 1)
                        f1 = scale_bps((f1_0 * drift) // 10_000, bps)
                        f2 = scale_bps((f2_0 * drift) // 10_000, bps)
                        prev_f1 = scale_bps((f1_0 * prev_drift) // 10_000, bps)
                        prev_f2 = scale_bps((f2_0 * prev_drift) // 10_000, bps)
                        idx = F.futures_index(f1, f2, roll_s)
                        prev_idx = F.futures_index(prev_f1, prev_f2, prev_roll_s)
                        prem = F.premium_ema(base_prem, idx, idx, idx + max(2, idx // 5_000))
                        obs = {
                            "open": True,
                            "futures": [f1, f2],
                            "open_seconds": roll_s,
                            "cycle": 0,
                            "premium_e8": prem,
                        }
                        if minute_idx > 0:
                            prev_m = F.mark_price(prev_idx, 0 if minute_idx == 1 else prem)
                            cur_m = F.mark_price(idx, prem)
                            obs["samples"] = ramp_samples(prev_m, cur_m)
                    else:
                        base_p = SPOT_BASE_E8[mid]
                        drift = 10_000 + 20 * minute_idx
                        prev_drift = 10_000 + 20 * max(0, minute_idx - 1)
                        price = scale_bps((base_p * drift) // 10_000, bps)
                        prev_price = scale_bps((base_p * prev_drift) // 10_000, bps)
                        prem = F.premium_ema(base_prem, price, price, price + max(2, price // 5_000))
                        obs = {"open": True, "price": price, "premium_e8": prem}
                        if minute_idx > 0:
                            prev_m = F.mark_price(prev_price, 0 if minute_idx == 1 else prem)
                            cur_m = F.mark_price(price, prem)
                            obs["samples"] = ramp_samples(prev_m, cur_m)
                    out[m.symbol] = obs
                return out

            return DynamicFeedSource(self.clock, feed_for_step)

        signers = {i: self.open_signer(i, make_feed(i)) for i in range(1, 8)}
        watcher = self.open_watcher()

        # Verify staggered batch due times across all 7 signers: 6 batches at +30,+60,...,+180s.
        for i in range(1, 8):
            offsets = {}
            for c in signers[i].core.pool.coins():
                offsets.setdefault(c.batch, set()).add(c.due - T0)
            self.assertEqual(offsets, {b: {30 * (b + 1)} for b in range(6)})

        # Minute 0 (T0): all 7 signers online; followers tick before primary leader, then converge.
        l0_t0 = Q.slot_leader(T0, 0, epoch=self.epoch)
        self.clock.now = T0
        for i in range(1, 8):
            if i != l0_t0:
                self.assertEqual((signers[i].tick(), signers[i].errors), (1, {}))
                self.assertEqual(signers[i].core.voted_step, 0)
        self.assertEqual((signers[l0_t0].tick(), signers[l0_t0].errors), (1, {}))
        self.assertEqual(signers[l0_t0].core.voted_step, T0)
        self.clock.now = T0 + 3
        for i in range(1, 8):
            if i != l0_t0:
                self.assertEqual((signers[i].tick(), signers[i].errors), (1, {}))
                self.assertEqual(signers[i].core.voted_step, T0)

        res0 = watcher.round()
        self.assertEqual(res0, {"bundles": 1, "certs": 1, "conflicts": 0, "slashes": 0})
        self.chain.settle_bundle_cospend(
            self.watcher_records("bundles")[-1],
            {i: self.signer_records(i) for i in range(1, 8)},
            self.events_paths,
        )

        # Rotate batch 0 at T0 + 30 across all 7 signers.
        self.clock.now = T0 + 30
        for i in range(1, 8):
            signers[i].tick()
        self.assertEqual(self.confirm_all_rotations(), 7 * 11)

        # Minute 1 (T0 + 60): 5-of-7 quorum with T0+60's rank-0 leader offline (fallback to rank 1).
        step1 = T0 + 60
        offline_1 = {
            Q.slot_leader(step1, 0, epoch=self.epoch),
            Q.slot_leader(step1, 6, epoch=self.epoch),
        }
        online_1 = [i for i in range(1, 8) if i not in offline_1]
        self.assertEqual(len(online_1), 5)
        l1_winner = Q.slot_leader(step1, 1, epoch=self.epoch)
        self.assertIn(l1_winner, online_1)
        res1 = self.run_committee_minute(signers, watcher, step1, online=online_1)
        self.assertEqual(res1, {"bundles": 1, "certs": 1, "conflicts": 0, "slashes": 0})
        cert1 = Q.QuorumStepCert.decode(bytes.fromhex(self.watcher_records("certs")[-1]["cert"]))
        l1_prop = next(
            S.proposal_of(r) for r in self.signer_records(l1_winner)
            if "proposal" in r and r["time"] == step1
        )
        self.assertEqual(cert1.checkpoint, l1_prop.checkpoint)

        # Rejoin offline_1 monotonically after T0 + 75 and rotate due batches through T0 + 90,
        # then run Minute 2 with ranks 0 and 1 BOTH offline (fallback to rank 2).
        for sub_t, who in ((T0 + 80, offline_1), (T0 + 90, range(1, 8))):
            self.clock.now = sub_t
            for i in who:
                signers[i].tick()
            self.confirm_all_rotations()

        step2 = T0 + 120
        offline_2 = {
            Q.slot_leader(step2, 0, epoch=self.epoch),
            Q.slot_leader(step2, 1, epoch=self.epoch),
        }
        online_2 = [i for i in range(1, 8) if i not in offline_2]
        l2_winner = Q.slot_leader(step2, 2, epoch=self.epoch)
        self.assertIn(l2_winner, online_2)
        res2 = self.run_committee_minute(signers, watcher, step2, online=online_2)
        self.assertEqual(res2, {"bundles": 1, "certs": 1, "conflicts": 0, "slashes": 0})

        # Rejoin offline_2 monotonically after T0 + 150 so overdue batches (T0+120 and T0+150)
        # complete rotation before Minute 3 (T0 + 180) rotates the final initial batch.
        for sub_t in (T0 + 155, T0 + 160):
            self.clock.now = sub_t
            for i in offline_2:
                signers[i].tick()
            self.confirm_all_rotations()

        step3 = T0 + 180
        res3 = self.run_committee_minute(signers, watcher, step3, online=range(1, 8))
        self.assertEqual(res3, {"bundles": 1, "certs": 1, "conflicts": 0, "slashes": 0})

        # Every initial epoch-0 beacon program across all 7 signers has now been rotated off chain!
        for i in range(1, 8):
            live_now = set(self.chain.beacon_utxos[i].values())
            self.assertEqual(len(self.chain.beacon_utxos[i]), 64)
            self.assertTrue(live_now.isdisjoint(initial_programs[i]))
            # Any stale Minute-0 root is rejected by live_beacon and by verify_market when checked
            # against a current live on-chain beacon program.
            stale_rec0 = self.signer_records(i)[0]
            stale_att = S.root_of(stale_rec0)
            self.assertIsNone(self.chain.live_beacon(i, stale_att))
            stale_leaf0, stale_proof0 = S.openings_of(stale_rec0)[0]
            live_prog = min(live_now)
            self.assertNotEqual(live_prog, stale_att.beacon)
            self.assertFalse(P.verify_market(
                stale_att,
                KEYS[i - 1],
                stale_leaf0,
                stale_proof0,
                self.descriptors[0],
                self.catalog_tree.proof(0),
                self.catalog_tree.root,
                beacon=live_prog,
                last_seq_no=stale_att.seq_no - 1,
            ))

            # Every signer maintains 64 live coins and distinct leased outpoints across its rounds.
            pool_live = [c for c in signers[i].core.pool.coins() if c.state != U.SPENT]
            self.assertEqual(len(pool_live), 64)
            leased_history = [
                (r["beacon_coin"]["txid"], r["beacon_coin"]["vout"])
                for r in self.signer_records(i)
                if "beacon_coin" in r
            ]
            self.assertEqual(len(leased_history), len(set(leased_history)))

        # Exercise PerpWatcher rejecting rotated-out Minute-0 roots through its live_beacon hook
        # (even though T0 is within max_age), then assembling a 5-of-7 bundle once 5 signers
        # publish roots under currently live rotated beacon programs.
        stale_dir = os.path.join(self.base, "stale-hook-check")
        stale_out = os.path.join(stale_dir, "out")
        os.makedirs(stale_out)
        stale_logs = {}
        for i in range(1, 8):
            p = os.path.join(stale_dir, f"signer-{i}.log")
            stale_logs[i] = p
            append_jsonl(p, self.signer_records(i)[0])
        stale_w_cfg = self.build_watcher_config(
            signers=[{"name": f"signer-{i}", "logs": [stale_logs[i]]} for i in range(1, 8)],
            state=os.path.join(stale_out, "state.json"),
            output=stale_out,
        )
        with W.PerpWatcher(
            stale_w_cfg,
            find_coins=self.chain.find_coins,
            live_beacon=self.chain.live_beacon,
            clock=self.clock,
        ) as stale_watcher:
            self.assertEqual(
                stale_watcher.round(),
                {"bundles": 0, "certs": 0, "conflicts": 0, "slashes": 0},
            )
            for i in range(1, 8):
                self.assertIn("its beacon is not live", stale_watcher.errors[f"signer {i}"])
            for i in range(1, 6):
                step3_rec = next(
                    r for r in self.signer_records(i) if "openings" in r and r["time"] == step3
                )
                append_jsonl(stale_logs[i], step3_rec)
            self.assertEqual(
                stale_watcher.round(),
                {"bundles": 1, "certs": 0, "conflicts": 0, "slashes": 0},
            )
            for i in range(1, 6):
                self.assertNotIn(f"signer {i}", stale_watcher.errors)
            stale_hook_bundles = read_jsonl(os.path.join(stale_out, "perp-bundles.log"))
            self.assertEqual(len(stale_hook_bundles), 1)
            self.assertTrue(stale_hook_bundles[0]["beacons_checked"])
            self.assertEqual(stale_hook_bundles[0]["signers"], [1, 2, 3, 4, 5])

        # Verify all 4 bundles and all 4 QuorumStepCerts across all 25 catalog markets.
        bundles = self.watcher_records("bundles")
        certs = self.watcher_records("certs")
        self.assertEqual(len(bundles), 4)
        self.assertEqual([c["step"] for c in certs], [T0, step1, step2, step3])

        for idx, (b_rec, c_rec) in enumerate(zip(bundles, certs, strict=True)):
            step = T0 + 60 * idx
            self.assertTrue(b_rec["beacons_checked"])
            self.assertEqual(len(b_rec["signers"]), 5)
            self.assertEqual(len(b_rec["medians"]), 25)
            cert = Q.QuorumStepCert.decode(bytes.fromhex(c_rec["cert"]))
            self.assertEqual(cert.encode().hex(), c_rec["cert"])
            self.assertTrue(cert.verify(
                KEYS, chain_id=self.chain_id, epoch=self.epoch, step=step, market_ids=MARKET_IDS,
            ))

            # At step2, verify the fallback rank-2 leader's exact CheckpointProposal won.
            if step == step2:
                w_prop = next(
                    S.proposal_of(r) for r in self.signer_records(l2_winner)
                    if "proposal" in r and r["time"] == step2
                )
                self.assertEqual(cert.checkpoint, w_prop.checkpoint)

            # Verify dual Merkle proofs (Format 3 root + catalog tree) and 5-of-7 median leaves.
            chosen_leaves_by_mid = {mid: [] for mid in MARKET_IDS}
            for slot, att_d in zip(b_rec["slots"], b_rec["attestations"], strict=True):
                r = slot["signer"]
                slot_beacon = bytes.fromhex(slot["beacon"])
                att = S.root_of(att_d)
                self.assertEqual(att.digest(), A.tagged_hash(P.TAG, att.message()))
                round_rec = next(
                    rec for rec in self.signer_records(r)
                    if "openings" in rec and rec.get("seq_no") == att.seq_no
                )
                openings = S.openings_of(round_rec)
                self.assertEqual(tuple(openings), MARKET_IDS)
                for desc in self.descriptors:
                    leaf, proof = openings[desc.market_id]
                    self.assertTrue(P.verify_market(
                        att,
                        KEYS[r - 1],
                        leaf,
                        proof,
                        desc,
                        self.catalog_tree.proof(desc.market_id),
                        self.catalog_tree.root,
                        beacon=slot_beacon,
                        last_seq_no=att.seq_no - 1,
                    ))
                    chosen_leaves_by_mid[desc.market_id].append(leaf)

            for mid, med_d in enumerate(b_rec["medians"]):
                leaves = chosen_leaves_by_mid[mid]
                self.assertEqual(med_d["market_id"], mid)
                self.assertEqual(med_d["symbol"], C.CATALOG[mid].symbol)
                self.assertEqual(
                    (med_d["mark"], med_d["twap60"], med_d["i_fund"], med_d["flags"]),
                    (
                        sorted(l.mark for l in leaves)[2],
                        sorted(l.twap60 for l in leaves)[2],
                        sorted(l.i_fund for l in leaves)[2],
                        P.SESSION_OPEN,
                    ),
                )
                if idx > 0:
                    # Ramp samples produce twap60 strictly between prior and current mark.
                    prev_med_d = bundles[idx - 1]["medians"][mid]
                    self.assertGreater(med_d["twap60"], prev_med_d["mark"])
                    self.assertLess(med_d["twap60"], med_d["mark"])
                    self.assertNotEqual(med_d["i_fund"], 0)

        # Pin independent fixed literal medians (mark, twap60) at Minute 0 and Minute 3 across
        # Crypto, Equity, Index, Spot Metal, Contango Energy, and Backwardation Energy.
        expected_medians_t0 = {
            0: (9_645_175_000_000, 9_645_175_000_000),
            3: (1_199_400_000, 1_199_400_000),
            8: (13_993_000_000, 13_993_000_000),
            18: (604_697_500_000, 604_697_500_000),
            20: (274_862_500_000, 274_862_500_000),
            22: (7_097_005_278, 7_097_005_278),
            23: (7_595_783_542, 7_595_783_542),
        }
        expected_medians_t3 = {
            0: (9_704_016_354_605, 9_695_174_060_047),
            3: (1_206_717_060, 1_205_617_500),
            8: (14_078_365_696, 14_065_537_496),
            18: (608_386_517_569, 607_832_156_097),
            20: (276_539_326_168, 276_287_343_680),
            22: (7_129_738_371, 7_124_845_870),
            23: (7_630_664_808, 7_625_451_801),
        }
        for mid, expected_pair in expected_medians_t0.items():
            m0 = bundles[0]["medians"][mid]
            self.assertEqual((m0["mark"], m0["twap60"]), expected_pair)
        for mid, expected_pair in expected_medians_t3.items():
            m3 = bundles[3]["medians"][mid]
            self.assertEqual((m3["mark"], m3["twap60"]), expected_pair)

        # Negative production checks on QuorumStepCert.verify, verify_proof, and verify_market.
        sample_cert = Q.QuorumStepCert.decode(bytes.fromhex(certs[-1]["cert"]))
        v0_key, v0_sig = sample_cert.votes[0]
        bad_v0_sig = bytes([v0_sig[0] ^ 0x01]) + v0_sig[1:]
        tampered_cert = replace(sample_cert, votes=((v0_key, bad_v0_sig), *sample_cert.votes[1:]))
        self.assertFalse(tampered_cert.verify(
            KEYS, chain_id=self.chain_id, epoch=self.epoch, step=step3, market_ids=MARKET_IDS,
        ))
        foreign_committee = (A.xonly_pubkey((99).to_bytes(32, "big")), *KEYS[1:])
        self.assertFalse(sample_cert.verify(
            foreign_committee, chain_id=self.chain_id, epoch=self.epoch, step=step3,
            market_ids=MARKET_IDS,
        ))
        self.assertFalse(sample_cert.verify(
            (*KEYS[1:], KEYS[0]), chain_id=self.chain_id, epoch=self.epoch, step=step3,
            market_ids=MARKET_IDS,
        ))
        self.assertFalse(sample_cert.verify(
            KEYS, chain_id=self.chain_id, epoch=self.epoch, step=step3 - 60,
            market_ids=MARKET_IDS,
        ))

        sample_slot = bundles[-1]["slots"][0]
        sample_r = sample_slot["signer"]
        sample_att = S.root_of(bundles[-1]["attestations"][0])
        sample_live_beacon = self.chain.live_beacon(sample_r, sample_att)
        self.assertEqual(sample_live_beacon, bytes.fromhex(sample_slot["beacon"]))
        sample_rec = next(
            rec for rec in self.signer_records(sample_r)
            if "openings" in rec and rec.get("seq_no") == sample_att.seq_no
        )
        sample_leaf, sample_proof = S.openings_of(sample_rec)[0]
        sample_desc = self.descriptors[0]
        sample_cat_proof = self.catalog_tree.proof(0)

        bad_leaf = replace(sample_leaf, mark=sample_leaf.mark + 1)
        bad_proof = (bytes([sample_proof[0][0] ^ 0x01]) + sample_proof[0][1:], *sample_proof[1:])
        bad_cat_proof = (
            bytes([sample_cat_proof[0][0] ^ 0x01]) + sample_cat_proof[0][1:],
            *sample_cat_proof[1:],
        )
        self.assertFalse(P.verify_proof(bad_leaf, sample_proof, sample_att.markets_root))
        self.assertFalse(P.verify_proof(sample_leaf, bad_proof, sample_att.markets_root))
        self.assertFalse(P.verify_proof(sample_desc, bad_cat_proof, self.catalog_tree.root))
        self.assertFalse(P.verify_market(
            sample_att, KEYS[sample_r - 1], bad_leaf, sample_proof,
            sample_desc, sample_cat_proof, self.catalog_tree.root,
            beacon=sample_live_beacon, last_seq_no=sample_att.seq_no - 1,
        ))
        self.assertFalse(P.verify_market(
            sample_att, KEYS[sample_r - 1], sample_leaf, bad_proof,
            sample_desc, sample_cat_proof, self.catalog_tree.root,
            beacon=sample_live_beacon, last_seq_no=sample_att.seq_no - 1,
        ))
        other_live_beacon = next(
            prog for prog in set(self.chain.beacon_utxos[sample_r].values())
            if prog != sample_live_beacon
        )
        self.assertFalse(P.verify_market(
            sample_att, KEYS[sample_r - 1], sample_leaf, sample_proof,
            sample_desc, sample_cat_proof, self.catalog_tree.root,
            beacon=other_live_beacon, last_seq_no=sample_att.seq_no - 1,
        ))
        for replayed_seq in (sample_att.seq_no, sample_att.seq_no + 1):
            self.assertFalse(P.verify_market(
                sample_att, KEYS[sample_r - 1], sample_leaf, sample_proof,
                sample_desc, sample_cat_proof, self.catalog_tree.root,
                beacon=sample_live_beacon, last_seq_no=replayed_seq,
            ))

        # Confirm distinct Format 3 roots across signers at step3 alongside identical QC votes.
        step3_roots = {
            S.root_of(next(r for r in self.signer_records(i) if "message" in r and r["time"] == step3)).markets_root
            for i in range(1, 8)
        }
        self.assertEqual(len(step3_roots), 7)

    def test_closed_sessions_halts_and_24_7_crypto_across_25_markets(self):
        phase = {"mode": "open_0"}

        def make_feed(signer_idx):
            bps = (signer_idx - 4) * 3

            def feed_fn(step):
                mode = phase["mode"]
                out = {}
                for m in C.CATALOG:
                    mid = m.market_id
                    tradfi = m.regime_class != C.CRYPTO_24_7
                    if m.roll_seconds:
                        f1_0, f2_0 = FUTURES_BASE_E8[mid]
                        bump = 10_500 if mode != "open_0" else 10_000
                        f1 = scale_bps((f1_0 * bump) // 10_000, bps)
                        f2 = scale_bps((f2_0 * bump) // 10_000, bps)
                        roll_s = 600 if mode == "open_0" else 660
                        idx = F.futures_index(f1, f2, roll_s)
                        if mode == "closed" and tradfi:
                            out[m.symbol] = {
                                "open": False,
                                "futures": [f1 * 2, f2 * 2],  # ignored while closed
                                "open_seconds": 9_999,
                                "cycle": 0,
                            }
                        elif mode == "reopen_halts" and mid == 22:
                            # WTI-USD hits PRICE_FLOOR breach -> auto-halted (flags = 3).
                            out[m.symbol] = {
                                "open": True,
                                "futures": [F.PRICE_FLOOR, f2],
                                "open_seconds": 720,
                                "cycle": 0,
                            }
                        elif mode == "reopen_halts" and tradfi:
                            out[m.symbol] = {
                                "open": True,
                                "futures": [f1, f2],
                                "open_seconds": 720,
                                "cycle": 0,
                                "premium_e8": 9_000,  # reset to 0 on session open
                            }
                        else:
                            out[m.symbol] = {
                                "open": True,
                                "futures": [f1, f2],
                                "open_seconds": 780 if mode == "unhalt" else roll_s,
                                "cycle": 0,
                                "premium_e8": 4_000,
                                "samples": [F.mark_price(idx, 4_000)] * 11,
                            }
                    else:
                        base_p = SPOT_BASE_E8[mid]
                        bump = (10_500 if tradfi and mode != "open_0"
                                else 10_000 + 25 * ((step - T0) // 60))
                        p = scale_bps((base_p * bump) // 10_000, bps)
                        if mode == "closed" and tradfi:
                            out[m.symbol] = {"open": False, "price": p * 3}
                        elif mode == "closed" and mid == 2:
                            # SOL-USD missing observation -> halted at prior leaf (flags = 3).
                            out[m.symbol] = None
                        elif mode == "closed" and mid == 7:
                            # DOGE-USD attempts illegal close on 24/7 crypto -> refused & halted (flags = 3).
                            out[m.symbol] = {"open": False, "price": p}
                        elif mode == "reopen_halts" and mid == 18:
                            # SP500-USD opens into an exchange halt (flags = 3).
                            out[m.symbol] = {"open": True, "halted": True, "price": p}
                        elif mode == "reopen_halts" and tradfi:
                            out[m.symbol] = {
                                "open": True,
                                "price": p,
                                "premium_e8": 12_000,  # reset to 0 on session open
                            }
                        else:
                            prem = 5_000
                            mk = F.mark_price(p, prem)
                            out[m.symbol] = {
                                "open": True,
                                "price": p,
                                "premium_e8": prem,
                                "samples": [mk - 100 * (11 - k) for k in range(11)],
                            }
                return out

            return DynamicFeedSource(self.clock, feed_fn)

        long_beacon = {"tau_rot": 3_600}
        signers = {i: self.open_signer(i, make_feed(i), beacon=long_beacon) for i in range(1, 8)}
        watcher = self.open_watcher()

        # Minute 0 (T0): signers 1..7 certify initial open print across all 25 markets.
        self.assertEqual(self.run_committee_minute(signers, watcher, T0)["certs"], 1)

        # Minute 1 (T0 + 60): +500 bps TradFi rally certified by signers 1..5 while signer 7 is down.
        phase["mode"] = "rally_1"
        self.assertEqual(
            self.run_committee_minute(signers, watcher, T0 + 60, online=(1, 2, 3, 4, 5))["certs"],
            1,
        )
        cert_rally = Q.QuorumStepCert.decode(bytes.fromhex(self.watcher_records("certs")[-1]["cert"]))
        bundle_rally = self.watcher_records("bundles")[-1]
        rally_medians = {m["market_id"]: m for m in bundle_rally["medians"]}

        # Minute 2 (T0 + 120): TradFi (8..24) closes; SOL-USD (2) & DOGE-USD (7) halt; healthy Crypto
        # (0,1,3,4,5,6) advances; signer 7 (stale pre-rally local state) replaces signer 5 in quorum!
        phase["mode"] = "closed"
        online_closed = (1, 2, 3, 4, 7)
        res_closed = self.run_committee_minute(signers, watcher, T0 + 120, online=online_closed)
        self.assertEqual(res_closed, {"bundles": 1, "certs": 1, "conflicts": 0, "slashes": 0})
        for i in online_closed:
            self.assertIn("SOL-USD", self.last_phase1_errors[i])
            self.assertIn("DOGE-USD", self.last_phase1_errors[i])

        cert_closed = Q.QuorumStepCert.decode(bytes.fromhex(self.watcher_records("certs")[-1]["cert"]))
        bundle_closed = self.watcher_records("bundles")[-1]
        closed_medians = {m["market_id"]: m for m in bundle_closed["medians"]}

        for mid in range(8, 25):
            # All 17 TradFi markets are closed (flags = 0) and preserve certified anchor & prices.
            self.assertEqual(closed_medians[mid]["flags"], 0)
            self.assertEqual(cert_closed.checkpoint.anchors[mid], cert_rally.checkpoint.anchors[mid])
            for r in (1, 2, 3, 4):
                root_recs = [rec for rec in self.signer_records(r) if "openings" in rec]
                prev_leaf = S.openings_of(root_recs[-2])[mid][0]
                cur_leaf = S.openings_of(root_recs[-1])[mid][0]
                self.assertEqual(
                    (cur_leaf.mark, cur_leaf.twap60, cur_leaf.i_fund, cur_leaf.flags),
                    (prev_leaf.mark, prev_leaf.twap60, prev_leaf.i_fund, 0),
                )
        for mid in (2, 7):
            # Halted Crypto markets keep SESSION_OPEN | FEED_HALTED = 3 and freeze each signer's
            # own last leaf plus the certified anchor across the 5-of-7 quorum.
            self.assertEqual(closed_medians[mid]["flags"], P.SESSION_OPEN | P.FEED_HALTED)
            frozen_marks = []
            for r in online_closed:
                root_recs = [rec for rec in self.signer_records(r) if "openings" in rec]
                prev_leaf = S.openings_of(root_recs[-2])[mid][0]
                cur_leaf = S.openings_of(root_recs[-1])[mid][0]
                self.assertEqual(
                    (cur_leaf.mark, cur_leaf.twap60, cur_leaf.i_fund, cur_leaf.flags),
                    (prev_leaf.mark, prev_leaf.twap60, prev_leaf.i_fund,
                     P.SESSION_OPEN | P.FEED_HALTED),
                )
                frozen_marks.append(prev_leaf.mark)
            self.assertEqual(closed_medians[mid]["mark"], sorted(frozen_marks)[2])
            self.assertEqual(cert_closed.checkpoint.anchors[mid], cert_rally.checkpoint.anchors[mid])
        for mid in (0, 1, 3, 4, 5, 6):
            # Healthy 24/7 Crypto markets remain open (flags = 1) and advance both mark and funding.
            self.assertEqual(closed_medians[mid]["flags"], P.SESSION_OPEN)
            self.assertGreater(closed_medians[mid]["mark"], rally_medians[mid]["mark"])
            self.assertNotEqual(
                cert_closed.checkpoint.anchors[mid].i_fund,
                cert_rally.checkpoint.anchors[mid].i_fund,
            )

        # Minute 3 (T0 + 180): TradFi reopens (resetting premium=0 and twap60=mark), while SP500-USD
        # (18) opens halted (flags = 3) and WTI-USD (22) halts on PRICE_FLOOR breach (flags = 3).
        phase["mode"] = "reopen_halts"
        res_reopen = self.run_committee_minute(signers, watcher, T0 + 180, online=online_closed)
        self.assertEqual(res_reopen["certs"], 1)
        cert_reopen = Q.QuorumStepCert.decode(bytes.fromhex(self.watcher_records("certs")[-1]["cert"]))
        reopen_medians = {m["market_id"]: m for m in self.watcher_records("bundles")[-1]["medians"]}

        for mid in (2, 7):
            self.assertEqual(reopen_medians[mid]["flags"], P.SESSION_OPEN)
        for mid in (18, 22):
            self.assertEqual(reopen_medians[mid]["flags"], P.SESSION_OPEN | P.FEED_HALTED)
            self.assertEqual(cert_reopen.checkpoint.anchors[mid], cert_closed.checkpoint.anchors[mid])
        for mid in (8, 19, 20, 23, 24):
            self.assertEqual(reopen_medians[mid]["flags"], P.SESSION_OPEN)
            self.assertEqual(reopen_medians[mid]["twap60"], reopen_medians[mid]["mark"])
            self.assertEqual(cert_reopen.checkpoint.anchors[mid].premium_e8, 0)

        # Minute 4 (T0 + 240): SP500-USD (18) and WTI-USD (22) unhalt cleanly to flags = 1.
        phase["mode"] = "unhalt"
        self.assertEqual(
            self.run_committee_minute(signers, watcher, T0 + 240, online=online_closed)["certs"],
            1,
        )
        unhalt_medians = {m["market_id"]: m for m in self.watcher_records("bundles")[-1]["medians"]}
        self.assertTrue(all(unhalt_medians[mid]["flags"] == P.SESSION_OPEN for mid in MARKET_IDS))

    def test_discrete_commodity_roll_anchoring_and_cycle_handoff(self):
        # Roll schedule across all 5 Commodities:
        # 20 (XAU), 21 (XAG): spot metals (roll_seconds = 0, cycle = 0).
        # 22 (WTI, contango), 23 (BRENT, backwardation), 24 (COPPER, contango): discrete 432,000s roll.
        schedule = {
            T0: (431_880, 0, 1),
            T0 + 60: (431_940, 0, 1),
            T0 + 120: (432_000, 0, 1),
            T0 + 180: (0, 1, 2),          # uncertified 4-of-7 minute: holds (432_000, 0)!
            T0 + 240: (0, 1, 2),          # 5-of-7 recovers via older cert(T0+120) handoff to (0, 1)
            T0 + 300: (60, 1, 2),         # cycle-1 roll progression accrues from cert(T0+240)
        }
        cycle2_legs = {
            22: (73 * F.E8, 7_550_000_000),
            23: (7_450_000_000, 7_280_000_000),
            24: (447_000_000, 461_000_000),
        }

        def make_feed(signer_idx):
            bps = (signer_idx - 4) * 2
            prem = 14_000 + (signer_idx - 4) * 500

            def feed_fn(step):
                open_s, cyc, leg_set = schedule[step]
                out = {}
                for m in C.CATALOG:
                    mid = m.market_id
                    if m.roll_seconds:
                        f1_0, f2_0 = (FUTURES_BASE_E8 if leg_set == 1 else cycle2_legs)[mid]
                        f1, f2 = scale_bps(f1_0, bps), scale_bps(f2_0, bps)
                        idx = F.futures_index(f1, f2, open_s)
                        mk = F.mark_price(idx, prem)
                        out[m.symbol] = {
                            "open": True,
                            "futures": [f1, f2],
                            "open_seconds": open_s,
                            "cycle": cyc,
                            "premium_e8": prem,
                            "samples": [mk] * 11,
                        }
                    else:
                        p = scale_bps(SPOT_BASE_E8[mid], bps)
                        mk = F.mark_price(p, prem)
                        out[m.symbol] = {
                            "open": True,
                            "price": p,
                            "premium_e8": prem,
                            "samples": [mk] * 11,
                        }
                return out

            return DynamicFeedSource(self.clock, feed_fn)

        long_beacon = {"tau_rot": 3_600}
        signers = {i: self.open_signer(i, make_feed(i), beacon=long_beacon) for i in range(1, 8)}
        watcher = self.open_watcher()

        # Steps T0, T0+60, T0+120: 5-of-7 certifies discrete roll steps up to 432,000.
        for step in (T0, T0 + 60, T0 + 120):
            self.assertEqual(
                self.run_committee_minute(signers, watcher, step, online=(1, 2, 3, 4, 5))["certs"],
                1,
            )

        certs = [Q.QuorumStepCert.decode(bytes.fromhex(c["cert"])) for c in self.watcher_records("certs")]
        cp0, cp1, cp2 = (c.checkpoint for c in certs)

        # Spot metals XAU-USD (20) and XAG-USD (21) carry zero futures legs, zero roll, zero cycle.
        for cp in (cp0, cp1, cp2):
            for spot_metal in (20, 21):
                a = cp.anchors[spot_metal]
                self.assertEqual((a.f1, a.f2, a.roll_seconds, a.cycle), (0, 0, 0, 0))

        # Pin exact independent literal anchors (f1, f2, roll_seconds, cycle, premium_e8, i_fund)
        # and roll_delta values across WTI (+), BRENT (-), and COPPER (+) without circular calls.
        self.assertEqual(
            {mid: (cp0.anchors[mid].f1, cp0.anchors[mid].f2, cp0.anchors[mid].roll_seconds,
                   cp0.anchors[mid].cycle, cp0.anchors[mid].premium_e8, cp0.anchors[mid].i_fund)
             for mid in (22, 23, 24)},
            {
                22: (7_101_420_000, 7_301_460_000, 431_880, 0, 0, 0),
                23: (7_601_520_000, 7_451_490_000, 431_880, 0, 0, 0),
                24: (435_087_000, 447_089_400, 431_880, 0, 0, 0),
            },
        )
        self.assertEqual(
            {mid: (cp1.anchors[mid].f1, cp1.anchors[mid].f2, cp1.anchors[mid].roll_seconds,
                   cp1.anchors[mid].cycle, cp1.anchors[mid].premium_e8, cp1.anchors[mid].i_fund)
             for mid in (22, 23, 24)},
            {
                22: (7_095_740_000, 7_295_620_000, 431_940, 0, 12_500, 125_859_356_783_617),
                23: (7_595_440_000, 7_445_530_000, 431_940, 0, 12_500, -82_832_067_447_398),
                24: (434_739_000, 446_731_800, 431_940, 0, 12_500, 7_559_437_839_863),
            },
        )
        self.assertEqual(
            {mid: (cp2.anchors[mid].f1, cp2.anchors[mid].f2, cp2.anchors[mid].roll_seconds,
                   cp2.anchors[mid].cycle, cp2.anchors[mid].premium_e8, cp2.anchors[mid].i_fund)
             for mid in (22, 23, 24)},
            {
                22: (7_095_740_000, 7_295_620_000, C.ROLL_SECONDS, 0, 12_500, 251_637_134_028_733),
                23: (7_595_440_000, 7_445_530_000, C.ROLL_SECONDS, 0, 12_500, -165_608_318_950_263),
                24: (434_739_000, 446_731_800, C.ROLL_SECONDS, 0, 12_500, 15_114_582_203_141),
            },
        )
        self.assertEqual(
            {mid: F.roll_delta(cp0.anchors[mid], 431_940, cycle=0) for mid in (22, 23, 24)},
            {22: 27_784, 23: -20_837, 24: 1_667},
        )
        self.assertEqual(
            {mid: F.roll_delta(cp1.anchors[mid], C.ROLL_SECONDS, cycle=0) for mid in (22, 23, 24)},
            {22: 27_765, 23: -20_824, 24: 1_666},
        )
        for prev_cp, cur_cp in ((cp0, cp1), (cp1, cp2)):
            for mid in (22, 23, 24):
                prev_a = prev_cp.anchors[mid]
                cur_a = cur_cp.anchors[mid]
                delta = F.roll_delta(prev_a, cur_a.roll_seconds, cycle=cur_a.cycle)
                # At constant certified legs and premium, mark jump minus roll funding is zero.
                m_before = F.mark_price(F.futures_index(prev_a.f1, prev_a.f2, prev_a.roll_seconds),
                                        prev_a.premium_e8)
                m_after = F.mark_price(F.futures_index(prev_a.f1, prev_a.f2, cur_a.roll_seconds),
                                       prev_a.premium_e8)
                self.assertEqual((m_after - m_before) * P.Q32 - delta * P.Q32, 0)

        # T0 + 180: only 4 signers online -> no QuorumStepCert formed!
        # Signers 1..4 advance to (0, cycle=1) using exact cert(T0+120), but get only 4 votes.
        res_4of7 = self.run_committee_minute(
            signers, watcher, T0 + 180, online=(1, 2, 3, 4), settle_cospend=False,
        )
        self.assertEqual(res_4of7["certs"], 0)

        # T0 + 240: 5 signers (1..5) online; newest cert is still cert(T0+120) (< step - 60),
        # which holds funding at cp2.i_fund and authorizes held cycle handoff to (0, cycle=1)!
        res_handoff = self.run_committee_minute(signers, watcher, T0 + 240, online=(1, 2, 3, 4, 5))
        self.assertEqual(res_handoff["certs"], 1)
        cp_handoff = Q.QuorumStepCert.decode(
            bytes.fromhex(self.watcher_records("certs")[-1]["cert"])
        ).checkpoint
        for mid in (22, 23, 24):
            self.assertEqual(
                (cp_handoff.anchors[mid].roll_seconds,
                 cp_handoff.anchors[mid].cycle,
                 cp_handoff.anchors[mid].i_fund),
                (0, 1, cp2.anchors[mid].i_fund),
            )

        # T0 + 300: cert(T0 + 240) == step - 60 authorizes normal cycle-1 roll accrual at 60s!
        self.assertEqual(
            self.run_committee_minute(signers, watcher, T0 + 300, online=(1, 2, 3, 4, 5))["certs"],
            1,
        )
        cp_c1 = Q.QuorumStepCert.decode(
            bytes.fromhex(self.watcher_records("certs")[-1]["cert"])
        ).checkpoint
        self.assertEqual(
            {mid: (cp_c1.anchors[mid].f1, cp_c1.anchors[mid].f2, cp_c1.anchors[mid].roll_seconds,
                   cp_c1.anchors[mid].cycle, cp_c1.anchors[mid].premium_e8, cp_c1.anchors[mid].i_fund)
             for mid in (22, 23, 24)},
            {
                22: (7_298_540_000, 7_548_490_000, 60, 1, 13_500, 407_258_987_880_685),
                23: (7_448_510_000, 7_278_544_000, 60, 1, 13_500, -260_326_229_166_732),
                24: (446_910_600, 460_907_800, 60, 1, 13_500, 23_863_889_201_701),
            },
        )
        self.assertEqual(
            {mid: F.roll_delta(cp_handoff.anchors[mid], 60, cycle=1) for mid in (22, 23, 24)},
            {22: 34_713, 23: -23_605, 24: 1_944},
        )

    def test_rational_split_and_cash_dividend_adjustments(self):
        phase = {"stage": "open_pre"}

        def make_feed(signer_idx):
            bps = (signer_idx - 4) * 3
            prem = 18_000 + (signer_idx - 4) * 600

            def feed_fn(step):
                stage = phase["stage"]
                out = {}
                for m in C.CATALOG:
                    mid = m.market_id
                    if m.roll_seconds:
                        f1_0, f2_0 = FUTURES_BASE_E8[mid]
                        f1, f2 = scale_bps(f1_0, bps), scale_bps(f2_0, bps)
                        idx = F.futures_index(f1, f2, 300)
                        mk = F.mark_price(idx, prem)
                        out[m.symbol] = {
                            "open": True, "futures": [f1, f2], "open_seconds": 300, "cycle": 0,
                            "premium_e8": prem, "samples": [mk] * 11,
                        }
                        continue
                    base_p = scale_bps(SPOT_BASE_E8[mid], bps)
                    if m.category != "Equity":
                        mk = F.mark_price(base_p, prem)
                        out[m.symbol] = {
                            "open": True, "price": base_p, "premium_e8": prem,
                            "samples": [mk] * 11,
                        }
                        continue
                    if stage in ("open_pre", "open_accrue"):
                        mk = F.mark_price(base_p, prem)
                        out[m.symbol] = {
                            "open": True, "price": base_p, "premium_e8": prem,
                            "samples": [mk] * 11,
                        }
                    elif stage == "closed":
                        out[m.symbol] = {"open": False, "price": base_p}
                    elif stage == "ex_open":
                        if mid == 8:
                            # NVDA-USD: 4-for-1 forward split ($140 -> $35 raw exchange print).
                            out[m.symbol] = {
                                "open": True, "price": scale_bps(35 * F.E8, bps),
                                "split": [4, 1], "premium_e8": 9_000,
                            }
                        elif mid == 10:
                            # MSTR-USD: 1-for-5 reverse split ($340 -> $1,700 raw exchange print).
                            out[m.symbol] = {
                                "open": True, "price": scale_bps(1_700 * F.E8, bps),
                                "split": [1, 5], "premium_e8": 9_000,
                            }
                        elif mid == 11:
                            # AAPL-USD: cash dividend $5.75 on $230 cum ($224.25 ex print), Sigma=40/39.
                            out[m.symbol] = {
                                "open": True, "price": scale_bps(22_425_000_000, bps),
                                "dividend": [230 * F.E8, 575_000_000], "premium_e8": 9_000,
                            }
                        elif mid == 9:
                            # TSLA-USD: halted ex-open 6-for-4 (= 3/2) split (0 -> 3 -> 1).
                            out[m.symbol] = {
                                "open": True, "halted": True,
                                "split": [6, 4],
                            }
                        elif mid == 16:
                            # COIN-USD: halted ex-open $11 dividend on $275 cum (Sigma=25/24, 0 -> 3 -> 1).
                            out[m.symbol] = {
                                "open": True, "halted": True,
                                "dividend": [275 * F.E8, 11 * F.E8],
                            }
                        elif mid == 17:
                            # HOOD-USD: terminal delisting at open -> permanent halt (flags = 3).
                            out[m.symbol] = {"open": True, "delisted": True}
                        else:
                            out[m.symbol] = {"open": True, "price": base_p}
                    elif stage == "post_ex_1":
                        if mid == 8:
                            raw = scale_bps(36 * F.E8, bps)
                            adj = F.Sigma(Fraction(4, 1)).index(raw)
                            mk = F.mark_price(adj, prem)
                            out[m.symbol] = {
                                "open": True, "price": raw, "premium_e8": prem,
                                "samples": [mk] * 11,
                            }
                        elif mid == 10:
                            raw = scale_bps(1_725 * F.E8, bps)
                            adj = F.Sigma(Fraction(1, 5)).index(raw)
                            mk = F.mark_price(adj, prem)
                            out[m.symbol] = {
                                "open": True, "price": raw, "premium_e8": prem,
                                "samples": [mk] * 11,
                            }
                        elif mid == 11:
                            raw = scale_bps(22_425_000_000, bps)
                            adj = F.Sigma(Fraction(40, 39)).index(raw)
                            mk = F.mark_price(adj, prem)
                            out[m.symbol] = {
                                "open": True, "price": raw, "premium_e8": prem,
                                "samples": [mk] * 11,
                            }
                        elif mid == 9:
                            # TSLA-USD unhalts from halted split open ($380 * 2/3 = $253.33333333).
                            raw = scale_bps(25_333_333_333, bps)
                            out[m.symbol] = {
                                "open": True, "price": raw, "premium_e8": 11_000,
                            }
                        elif mid == 16:
                            # COIN-USD unhalts from halted dividend open ($275 - $11 = $264 ex).
                            raw = scale_bps(264 * F.E8, bps)
                            out[m.symbol] = {
                                "open": True, "price": raw, "premium_e8": 11_000,
                            }
                        elif mid == 17:
                            out[m.symbol] = {"open": True, "price": base_p}
                        else:
                            mk = F.mark_price(base_p, prem)
                            out[m.symbol] = {
                                "open": True, "price": base_p, "premium_e8": prem,
                                "samples": [mk] * 11,
                            }
                return out

            return DynamicFeedSource(self.clock, feed_fn)

        long_beacon = {"tau_rot": 3_600}
        signers = {i: self.open_signer(i, make_feed(i), beacon=long_beacon) for i in range(1, 8)}
        watcher = self.open_watcher()
        online = (2, 3, 4, 5, 6)

        # T0 & T0+60: open session accrues nonzero certified funding on all Equities.
        self.assertEqual(self.run_committee_minute(signers, watcher, T0, online=online)["certs"], 1)
        phase["stage"] = "open_accrue"
        self.assertEqual(
            self.run_committee_minute(signers, watcher, T0 + 60, online=online)["certs"], 1,
        )
        # T0+120: close all Equities so corporate actions apply at T0+180 session open.
        phase["stage"] = "closed"
        self.assertEqual(
            self.run_committee_minute(signers, watcher, T0 + 120, online=online)["certs"], 1,
        )
        cp_closed = Q.QuorumStepCert.decode(
            bytes.fromhex(self.watcher_records("certs")[-1]["cert"])
        ).checkpoint

        # T0+180: ex-open with forward split, reverse split, cash dividend, halted ex-opens, delist.
        phase["stage"] = "ex_open"
        res_ex = self.run_committee_minute(signers, watcher, T0 + 180, online=online)
        self.assertEqual(res_ex, {"bundles": 1, "certs": 1, "conflicts": 0, "slashes": 0})
        cp_ex = Q.QuorumStepCert.decode(
            bytes.fromhex(self.watcher_records("certs")[-1]["cert"])
        ).checkpoint
        ex_medians = {m["market_id"]: m for m in self.watcher_records("bundles")[-1]["medians"]}

        # Reduced rational Sigma factors are persisted across all online signers.
        for i in online:
            self.assertEqual(signers[i].core.markets[8].state.sigma.factor, Fraction(4, 1))
            self.assertEqual(signers[i].core.markets[10].state.sigma.factor, Fraction(1, 5))
            self.assertEqual(signers[i].core.markets[11].state.sigma.factor, Fraction(40, 39))
            self.assertEqual(signers[i].core.markets[9].state.sigma.factor, Fraction(3, 2))
            self.assertEqual(signers[i].core.markets[16].state.sigma.factor, Fraction(25, 24))
            self.assertTrue(signers[i].core.markets[17].state.sigma.terminal)
            self.assertTrue(signers[i].core.markets[9].state.pending_open)
            self.assertTrue(signers[i].core.markets[16].state.pending_open)
            self.assertTrue(signers[i].core.markets[16].state.pending_dividend)

        # Index continuity on NVDA ($140), MSTR ($340), AAPL ($230), with signer 4 at 0 bps = median.
        self.assertEqual(ex_medians[8]["mark"], 140 * F.E8)
        self.assertEqual(ex_medians[10]["mark"], 340 * F.E8)
        self.assertEqual(ex_medians[11]["mark"], 230 * F.E8)
        for mid in (8, 10, 11):
            self.assertEqual(ex_medians[mid]["twap60"], ex_medians[mid]["mark"])
            self.assertEqual(cp_ex.anchors[mid].premium_e8, 0)

        # NVDA and MSTR (splits) accrue base_funding(index, 0) while AAPL (dividend) freezes i_fund!
        self.assertNotEqual(cp_ex.anchors[8].i_fund, cp_closed.anchors[8].i_fund)
        self.assertNotEqual(cp_ex.anchors[10].i_fund, cp_closed.anchors[10].i_fund)
        self.assertEqual(cp_ex.anchors[11].i_fund, cp_closed.anchors[11].i_fund)
        for halted_mid in (9, 16, 17):
            self.assertEqual(ex_medians[halted_mid]["flags"], P.SESSION_OPEN | P.FEED_HALTED)
            self.assertEqual(cp_ex.anchors[halted_mid], cp_closed.anchors[halted_mid])

        # T0+240: AAPL resumes normal funding accrual; TSLA & COIN unhalt cleanly; HOOD stays terminal.
        phase["stage"] = "post_ex_1"
        self.assertEqual(
            self.run_committee_minute(signers, watcher, T0 + 240, online=online)["certs"], 1,
        )
        cp_post = Q.QuorumStepCert.decode(
            bytes.fromhex(self.watcher_records("certs")[-1]["cert"])
        ).checkpoint
        post_medians = {m["market_id"]: m for m in self.watcher_records("bundles")[-1]["medians"]}

        # AAPL now accrues funding normally; COIN's first unhalted print freezes funding via pending_dividend!
        self.assertNotEqual(cp_post.anchors[11].i_fund, cp_ex.anchors[11].i_fund)
        self.assertEqual(cp_post.anchors[16].i_fund, cp_ex.anchors[16].i_fund)
        self.assertEqual(post_medians[16]["mark"], 275 * F.E8)
        self.assertEqual(post_medians[16]["twap60"], post_medians[16]["mark"])
        self.assertEqual(cp_post.anchors[16].premium_e8, 0)
        self.assertEqual(post_medians[9]["flags"], P.SESSION_OPEN)
        self.assertEqual(cp_post.anchors[9].premium_e8, 0)
        self.assertEqual(post_medians[17]["flags"], P.SESSION_OPEN | P.FEED_HALTED)

        # Non-equity markets reject corporate adjustments outright.
        for non_eq_id in (0, 18, 20, 22):
            st = F.MarketState(self.descriptors[non_eq_id].leaf(100 * F.E8, 100 * F.E8, 0, 0))
            self.assertRaises(ValueError, st.advance, T0, 1, price=50 * F.E8, split=(2, 1))
            self.assertRaises(ValueError, st.advance, T0, 1, price=90 * F.E8, dividend=(100, 10))

    def test_equivocation_detection_and_oracle_bond_v2_slashing(self):
        # Register oracle-bond-v2 bonds across all 7 signers, covering STATE=0 (BONDED),
        # STATE=1 (NOTICED), multiple coins per signer, and nonzero fee_atoms.
        notice_seconds = 30 * 86_400
        notice_seq = B.notice_sequence(notice_seconds)
        bonds_by_signer = {}
        tracked_coins = {}
        for i in range(1, 8):
            pb = W.PerpBond(KEYS[i - 1], self.bond_asset, notice_seq, self.receipt_cmr)
            if i == 6:
                c0 = self.chain.add_bond_coin(pb, amount=2_500_037, state=B.BONDED, signer_index=i)
                c1 = self.chain.add_bond_coin(pb, amount=1_200_019, state=B.NOTICED, signer_index=i)
                tracked_coins[i] = [c0, c1]
            else:
                st = B.NOTICED if i == 4 else B.BONDED
                c0 = self.chain.add_bond_coin(pb, amount=1_000_021 + 100 * i, state=st, signer_index=i)
                tracked_coins[i] = [c0]
            bonds_by_signer[i] = [{
                "asset": self.bond_asset,
                "notice": notice_seconds,
                "receipt_cmr": self.receipt_cmr.hex(),
                "coins": tracked_coins[i],
            }]

        # Choose a minute where signer 2 is rank-0 slot leader so signer 2's proposal equivocation
        # directly forces honest signers to exclude signer 2 and rotate to rank-1 leader.
        step = T0
        while Q.slot_leader(step, 0, epoch=self.epoch) != 2:
            step += 60
        self.clock.now = step

        def make_feed(signer_idx):
            bps = (signer_idx - 4) * 3

            def feed_fn(st):
                out = {}
                for m in C.CATALOG:
                    mid = m.market_id
                    if m.roll_seconds:
                        f1_0, f2_0 = FUTURES_BASE_E8[mid]
                        out[m.symbol] = {
                            "open": True,
                            "futures": [scale_bps(f1_0, bps), scale_bps(f2_0, bps)],
                            "open_seconds": 600,
                            "cycle": 0,
                        }
                    else:
                        out[m.symbol] = {"open": True, "price": scale_bps(SPOT_BASE_E8[mid], bps)}
                return out

            return DynamicFeedSource(self.clock, feed_fn)

        long_beacon = {"tau_rot": 3_600}
        signers = {
            i: self.open_signer(i, make_feed(i), beacon=dict(long_beacon, start=step))
            for i in range(1, 8)
        }
        watcher = self.open_watcher(bonds_by_signer=bonds_by_signer, fee_atoms=25)

        # 1. Rank-0 leader (signer 2) publishes Phase 1, then double-signs a rival CheckpointProposal.
        self.assertEqual(signers[2].tick(), 1)
        rec2 = self.signer_records(2)[0]
        prop2 = S.proposal_of(rec2)
        rival_cp2 = replace(
            prop2.checkpoint,
            anchors=(replace(prop2.checkpoint.anchors[0], premium_e8=7_777),)
            + prop2.checkpoint.anchors[1:],
        )
        rival_prop2 = Q.CheckpointProposal(
            KEYS[1], prop2.markets_root, prop2.seq_no, rival_cp2,
        ).sign(SECRETS[1])
        append_jsonl(self.signer_log_path(2), {
            "proposal": rival_prop2.message().hex(),
            "proposal_signature": rival_prop2.signature.hex(),
        })

        # Honest signers (1, 3, 4, 5, 6, 7) detect signer 2's proposal equivocation, withhold votes
        # for signer 2 (and withhold fallback votes prior to leader_timeout expiry), then rotate to
        # rank-1 leader after leader_timeout and certify 5-of-7+ quorum!
        honest = [i for i in range(1, 8) if i != 2]
        for i in honest:
            self.assertEqual(signers[i].tick(), 1)
            self.assertLess(signers[i].core.voted_step, step)
            self.assertIn("signer 2 equivocated", signers[i].errors.get("proposal", ""))
        self.clock.now = step + self.signer_template["leader_timeout"] - 1
        for i in honest:
            self.assertEqual(signers[i].tick(), 0)
            self.assertLess(signers[i].core.voted_step, step)
        self.clock.now = step + self.signer_template["leader_timeout"]
        for i in honest:
            self.assertEqual((signers[i].tick(), signers[i].errors), (1, {}))
            self.assertEqual(signers[i].core.voted_step, step)

        # 2. Signer 3 equivocates on Format 3 root (two distinct markets_root values at `step`).
        att3 = S.root_of(self.signer_records(3)[0])
        rival_att3 = replace(
            att3, markets_root=b"\x33" * 32, seq_no=att3.seq_no + 1, signature=b"",
        ).sign(SECRETS[2])
        append_jsonl(self.signer_log_path(3), {
            "message": rival_att3.message().hex(),
            "signature": rival_att3.signature.hex(),
        })

        # 3. Signer 5 signs the SAME markets_root under a second beacon (recorded, NOT bond-slashable).
        att5 = S.root_of(self.signer_records(5)[0])
        same_root_att5 = replace(att5, beacon=b"\x55" * 32, signature=b"").sign(SECRETS[4])
        append_jsonl(self.signer_log_path(5), {
            "message": same_root_att5.message().hex(),
            "signature": same_root_att5.signature.hex(),
        })

        # 4. Signer 6 (holding 1 BONDED + 1 NOTICED coin) double-signs a cross-epoch QuorumStepCert
        # vote for the same (chain_id, committee_hash, step)!
        voted_cp6, _ = S.vote_of(self.signer_records(6)[-1])
        cross_epoch_cp6 = replace(voted_cp6, epoch=self.epoch + 1)
        cross_vote6 = cross_epoch_cp6.sign(SECRETS[5])
        append_jsonl(self.signer_log_path(6), S.vote_record(cross_epoch_cp6, cross_vote6))

        # Watcher processes all 7 logs:
        # - 1 valid 5-of-7 bundle + 1 valid QuorumStepCert (certifying rank-1 leader)
        # - 4 conflicts: signer 2 (proposal, non-slashable), signer 3 (root, slashable),
        #                signer 5 (same-root two beacons, non-slashable), signer 6 (vote, slashable)
        # - 3 slash transactions built, covenant-verified, and broadcast (1 for signer 3, 2 for signer 6)!
        result = watcher.round()
        self.assertEqual(result, {"bundles": 1, "certs": 1, "conflicts": 4, "slashes": 3})
        self.assertEqual(watcher.errors, {})

        l1_leader = Q.slot_leader(step, 1, epoch=self.epoch)
        cert = Q.QuorumStepCert.decode(bytes.fromhex(self.watcher_records("certs")[0]["cert"]))
        self.assertEqual(cert.checkpoint, S.proposal_of(self.signer_records(l1_leader)[0]).checkpoint)

        conflicts = {(c["signer"], c["kind"]): c for c in self.watcher_records("conflicts")}
        self.assertEqual(set(conflicts), {
            (2, K.PROPOSAL),
            (3, K.ROOT),
            (5, K.ROOT),
            (6, K.STEP),
        })
        self.assertFalse(conflicts[(2, K.PROPOSAL)]["slashable"])
        self.assertTrue(conflicts[(3, K.ROOT)]["slashable"])
        self.assertFalse(conflicts[(5, K.ROOT)]["slashable"])
        self.assertTrue(conflicts[(6, K.STEP)]["slashable"])

        slashes = self.watcher_records("slashes")
        self.assertEqual(len(slashes), 3)
        self.assertEqual(len(self.chain.slashed_txs), 3)
        # Signers 3 and 6 have zero remaining unspent bond coins on chain; signers 1,2,4,5,7 untouched.
        for i in range(1, 8):
            pb = W.PerpBond(KEYS[i - 1], self.bond_asset, notice_seq, self.receipt_cmr)
            rem = self.chain.find_coins(pb)
            self.assertEqual(len(rem), 0 if i in (3, 6) else 1, f"signer {i}")

        by_path_state = {(s["path"], s["coin"]["state"]): s for s in slashes}
        self.assertEqual(set(by_path_state), {
            ("slash_f3_root", B.BONDED),
            ("slash_qc", B.BONDED),
            ("slash_qc", B.NOTICED),
        })
        for slash in slashes:
            amt = slash["coin"]["amount"]
            expected_burn = (9_500 * amt) // 10_000
            self.assertEqual(slash["burn"]["amount"], expected_burn)
            self.assertEqual(slash["fee"], 25)
            self.assertEqual(slash["presenter"]["amount"], amt - expected_burn - 25)
            # Verify W.satisfy attaches the 4-item Simplicity Taproot witness without altering txid.
            fake_seqc = {"cmr": W.CMR, "executed": True, "witness_hex": "aa55", "program_hex": "bb66"}
            with mock.patch.object(W.B, "seqc", return_value=fake_seqc):
                satisfied = W.satisfy(slash, "seqc", "expanded_source", "dd" * 32)
            full_tx = T.Tx.parse(satisfied["raw"])
            self.assertEqual(full_tx.txid(), slash["txid"])
            self.assertEqual(
                [w.hex() for w in full_tx.vin[0].witness],
                ["aa55", "bb66", W.CMR, slash["control_block"]],
            )

        # Negative checks against BOTH production slash construction/witness assembly (compose_slash,
        # slash_path, satisfy, Equivocation, EquivocationDetector) AND simulated covenant predicates
        # (under-burn, control block, signature, duplicate root, and duplicate checkpoint).
        sample_slash = copy.deepcopy(by_path_state[("slash_f3_root", B.BONDED)])
        pb1 = W.PerpBond(KEYS[0], self.bond_asset, notice_seq, self.receipt_cmr)
        pb2 = W.PerpBond(KEYS[1], self.bond_asset, notice_seq, self.receipt_cmr)
        pb3 = W.PerpBond(KEYS[2], self.bond_asset, notice_seq, self.receipt_cmr)
        pb5 = W.PerpBond(KEYS[4], self.bond_asset, notice_seq, self.receipt_cmr)
        pb6 = W.PerpBond(KEYS[5], self.bond_asset, notice_seq, self.receipt_cmr)
        fresh_coin = self.chain.add_bond_coin(pb3, amount=sample_slash["coin"]["amount"], signer_index=3)
        ev3 = W._evidence_of(conflicts[(3, K.ROOT)])
        fresh_slash = W.compose_slash(pb3, fresh_coin, ev3, self.chain.pay_to, 25)
        self.assertIsNotNone(self.chain.verify_slash_covenant(fresh_slash))

        # Production compose_slash / slash_path / satisfy negatives:
        # a) Mismatched bond key, empty presenter script, dust coin (< 95% burn + 1 atom), invalid state.
        self.assertRaisesRegex(
            ValueError, "another key", W.compose_slash, pb1, fresh_coin, ev3, self.chain.pay_to, 25,
        )
        self.assertRaisesRegex(
            ValueError, "empty script", W.compose_slash, pb3, fresh_coin, ev3, b"", 25,
        )
        self.assertRaisesRegex(
            ValueError, "cannot burn 95%",
            W.compose_slash, pb3, dict(fresh_coin, amount=1), ev3, self.chain.pay_to, 0,
        )
        self.assertRaisesRegex(
            ValueError, "state is 0 or 1",
            W.compose_slash, pb3, dict(fresh_coin, state=2), ev3, self.chain.pay_to, 25,
        )
        # b) Non-slashable proposal conflict, same-root dual-beacon conflict, and bad-signature evidence.
        ev_prop2 = W._evidence_of(conflicts[(2, K.PROPOSAL)])
        coin2 = self.chain.find_coins(pb2)[0]
        self.assertRaisesRegex(
            ValueError, "does not slash",
            W.compose_slash, pb2, coin2, ev_prop2, self.chain.pay_to, 25,
        )
        ev_same_root5 = W._evidence_of(conflicts[(5, K.ROOT)])
        coin5 = self.chain.find_coins(pb5)[0]
        self.assertTrue(ev_same_root5.verify())
        self.assertFalse(ev_same_root5.bond_slashable)
        self.assertRaisesRegex(
            ValueError, "does not slash",
            W.compose_slash, pb5, coin5, ev_same_root5, self.chain.pay_to, 25,
        )
        bad_ev3_sig = bytes([ev3.second[1][0] ^ 0x01]) + ev3.second[1][1:]
        bad_sig_ev3 = replace(ev3, second=(ev3.second[0], bad_ev3_sig))
        self.assertFalse(bad_sig_ev3.verify())
        self.assertRaisesRegex(
            ValueError, "does not slash",
            W.compose_slash, pb3, fresh_coin, bad_sig_ev3, self.chain.pay_to, 25,
        )
        # c) Duplicate-root and duplicate-checkpoint evidence rejected by detector, Equivocation,
        #    slash_path, and compose_slash.
        att3_resigned = replace(att3, signature=b"").sign(SECRETS[2], b"\x11" * 32)
        self.assertNotEqual(att3.signature, att3_resigned.signature)
        dup_det = K.EquivocationDetector(KEYS)
        self.assertIsNone(dup_det.observe_root(att3))
        self.assertIsNone(dup_det.observe_root(att3_resigned))
        dup_root_ev = K.Equivocation(
            K.ROOT, KEYS[2], ("time", step),
            (att3.message(), att3.signature),
            (att3_resigned.message(), att3_resigned.signature),
        )
        self.assertFalse(dup_root_ev.verify())
        self.assertRaisesRegex(ValueError, "does not slash", W.slash_path, dup_root_ev)
        self.assertRaisesRegex(
            ValueError, "does not slash",
            W.compose_slash, pb3, fresh_coin, dup_root_ev, self.chain.pay_to, 25,
        )

        _, sig6_a = voted_cp6.sign(SECRETS[5], b"\x21" * 32)
        _, sig6_b = voted_cp6.sign(SECRETS[5], b"\x22" * 32)
        self.assertNotEqual(sig6_a, sig6_b)
        self.assertIsNone(dup_det.observe_vote(voted_cp6, (KEYS[5], sig6_a)))
        self.assertIsNone(dup_det.observe_vote(voted_cp6, (KEYS[5], sig6_b)))
        dup_qc_ev = K.Equivocation(
            K.STEP, KEYS[5], ("t_prev", self.chain_id, Q.committee_digest(KEYS), step),
            (voted_cp6.message(), sig6_a),
            (voted_cp6.message(), sig6_b),
        )
        self.assertFalse(dup_qc_ev.verify())
        self.assertRaisesRegex(ValueError, "does not slash", W.slash_path, dup_qc_ev)
        temp_coin6 = self.chain.add_bond_coin(pb6, amount=1_500_000, signer_index=6)
        self.assertRaisesRegex(
            ValueError, "does not slash",
            W.compose_slash, pb6, temp_coin6, dup_qc_ev, self.chain.pay_to, 25,
        )
        # d) Production W.satisfy rejects mismatched CMR, failed Bit-Machine execution, and bad hex.
        with mock.patch.object(
            W.B, "seqc",
            return_value={"cmr": "00" * 32, "executed": True, "witness_hex": "aa55", "program_hex": "bb66"},
        ):
            self.assertRaisesRegex(
                ValueError, "another root",
                W.satisfy, fresh_slash, "seqc", "expanded_source", "dd" * 32,
            )
        with mock.patch.object(
            W.B, "seqc",
            return_value={"cmr": W.CMR, "executed": False, "exec_error": "jet_verify failed"},
        ):
            self.assertRaisesRegex(
                ValueError, "bond program refuses this slash.*jet_verify failed",
                W.satisfy, fresh_slash, "seqc", "expanded_source", "dd" * 32,
            )
        with mock.patch.object(
            W.B, "seqc",
            return_value={"cmr": W.CMR, "executed": True, "witness_hex": "zz", "program_hex": "bb66"},
        ):
            self.assertRaises(
                ValueError, W.satisfy, fresh_slash, "seqc", "expanded_source", "dd" * 32,
            )

        # Simulated covenant negative checks:
        # 1) 1 atom too little burned in output 0.
        under_burn_tx = T.Tx.parse(fresh_slash["tx"])
        under_burn_tx.vout[0].amount -= 1
        under_burn_tx.vout[1].amount += 1
        bad_burn = dict(fresh_slash, tx=under_burn_tx.serialize(witness=False).hex(),
                        txid=under_burn_tx.txid())
        self.assertRaisesRegex(ValueError, "95% OP_RETURN burn", self.chain.verify_slash_covenant, bad_burn)

        # 2) Corrupted control block.
        bad_cb = dict(fresh_slash, control_block="bf" + fresh_slash["control_block"][2:])
        self.assertRaisesRegex(ValueError, "control block", self.chain.verify_slash_covenant, bad_cb)

        # 3) Corrupted BIP-340 signature in Simplicity witness PATH.
        bad_wit = copy.deepcopy(fresh_slash)
        path_s = bad_wit["witness"]["PATH"]["value"]
        last_sig_pos = path_s.rfind("0x") + 2
        flipped_nibble = "0" if path_s[last_sig_pos] != "0" else "1"
        bad_wit["witness"]["PATH"]["value"] = (
            path_s[:last_sig_pos] + flipped_nibble + path_s[last_sig_pos + 1:]
        )
        self.assertRaisesRegex(ValueError, "signature verification failed",
                               self.chain.verify_slash_covenant, bad_wit)

        # 4) Duplicate-root witness PATH (valid signatures over identical markets_root at equal time).
        same_root_att3 = replace(att3, beacon=b"\x34" * 32, signature=b"").sign(SECRETS[2])
        dup_root_slash = copy.deepcopy(fresh_slash)
        dup_root_slash["witness"]["PATH"]["value"] = (
            f"Right(Left(({W._root_value(att3.message(), att3.signature)}, "
            f"{W._root_value(same_root_att3.message(), same_root_att3.signature)})))"
        )
        self.assertRaisesRegex(
            ValueError, "slash_f3_root requires distinct roots",
            self.chain.verify_slash_covenant, dup_root_slash,
        )

        # 5) Duplicate-checkpoint witness PATH (two valid distinct signatures over one checkpoint).
        ev6 = W._evidence_of(conflicts[(6, K.STEP)])
        fresh_qc_slash = W.compose_slash(pb6, temp_coin6, ev6, self.chain.pay_to, 25)
        self.assertIsNotNone(self.chain.verify_slash_covenant(fresh_qc_slash))
        dup_qc_slash = copy.deepcopy(fresh_qc_slash)
        dup_qc_slash["witness"]["PATH"]["value"] = (
            f"Right(Right(Left((0x{voted_cp6.chain_id.hex()}, "
            f"0x{voted_cp6.committee_hash.hex()}, {voted_cp6.step}, "
            f"{W._vote_value(voted_cp6.message(), sig6_a)}, "
            f"{W._vote_value(voted_cp6.message(), sig6_b)}))))"
        )
        self.assertRaisesRegex(
            ValueError, "slash_qc requires two distinct checkpoint messages",
            self.chain.verify_slash_covenant, dup_qc_slash,
        )
        del self.chain.bond_utxos[(temp_coin6["txid"], temp_coin6["vout"])]

        # Restarting PerpWatcher slashes the newly added unspent coin of known equivocator signer 3
        # once without re-emitting conflicts or repeating the 3 previously slashed coins, and a
        # subsequent restart emits zero records.
        watcher.close()
        restarted = self.open_watcher(bonds_by_signer=bonds_by_signer, fee_atoms=25)
        self.assertEqual(restarted.round(), {"bundles": 0, "certs": 0, "conflicts": 0, "slashes": 1})
        self.assertEqual(len(self.watcher_records("slashes")), 4)
        restarted.close()
        restarted_idle = self.open_watcher(bonds_by_signer=bonds_by_signer, fee_atoms=25)
        self.assertEqual(restarted_idle.round(), {"bundles": 0, "certs": 0, "conflicts": 0, "slashes": 0})
        self.assertEqual(len(self.watcher_records("slashes")), 4)


if __name__ == "__main__":
    unittest.main()
