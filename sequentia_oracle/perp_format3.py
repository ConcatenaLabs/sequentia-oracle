# Copyright (c) 2027 The Sequentia developers
# Distributed under the MIT software license.
"""Format 3 portfolio roots, market leaves and depth-8 trees."""

from dataclasses import dataclass, replace
from hashlib import sha256
from struct import Struct

from . import attestation as A

VERSION = 3
TAG = "Sequentia/oracle/perp-root"
DEPTH = 8
MIN_TIME = 500_000_000
MAX_PRICE = 10**16
Q32 = 1 << 32
MAX_FUND = 10**20 * Q32
SESSION_OPEN = 1
FEED_HALTED = 2

_ROOT = Struct("<B32sIB32sQ32s")
_LEAF = Struct("<BH32s32sQQ16sBB")
MESSAGE_LEN = _ROOT.size
LEAF_LEN = _LEAF.size


def check_int(name, value, low, high):
    if type(value) is not int or not low <= value <= high:
        raise ValueError(f"{name} must be an integer in {low}..{high}")


def check_bytes(name, value, size=32):
    if not isinstance(value, bytes) or len(value) != size:
        raise ValueError(f"{name} must be {size} bytes")


def check_key(key):
    check_bytes("key", key)
    if A._lift_x(int.from_bytes(key, "big")) is None:
        raise ValueError("invalid x-only public key")


def check_market(market_id, base, quote, decimals):
    check_int("market_id", market_id, 0, (1 << DEPTH) - 1)
    check_bytes("base", base)
    check_bytes("quote", quote)
    if base == quote:
        raise ValueError("base and quote must differ")
    check_int("decimals", decimals, 0, 12)


@dataclass(frozen=True)
class AttestationV3:
    key: bytes
    time: int
    markets_root: bytes
    seq_no: int
    beacon: bytes
    signature: bytes = b""

    def __post_init__(self):
        check_key(self.key)
        check_int("time", self.time, MIN_TIME, 2**32 - 1)
        check_bytes("markets_root", self.markets_root)
        check_int("seq_no", self.seq_no, 0, 2**64 - 1)
        check_bytes("beacon", self.beacon)
        if self.beacon == A.NO_BEACON:
            raise ValueError("format 3 requires a live beacon")
        if not isinstance(self.signature, bytes) or self.signature:
            check_bytes("signature", self.signature, 64)

    def message(self):
        return _ROOT.pack(VERSION, self.key, self.time, DEPTH, self.markets_root,
                          self.seq_no, self.beacon)

    @classmethod
    def decode(cls, message, signature=b""):
        check_bytes("format-3 message", message, MESSAGE_LEN)
        version, key, time, depth, root, seq, beacon = _ROOT.unpack(message)
        if version != VERSION or depth != DEPTH:
            raise ValueError("wrong format version or tree depth")
        return cls(key, time, root, seq, beacon, signature)

    def digest(self):
        return A.tagged_hash(TAG, self.message())

    def sign(self, secret, aux=bytes(32)):
        if A.xonly_pubkey(secret) != self.key:
            raise ValueError("the secret belongs to another signer")
        return replace(self, signature=A.schnorr_sign(secret, self.digest(), aux))

    def verify(self, key, *, last_seq_no=None, beacon=None):
        """Pin the signer and optionally check the prior sequence and live program."""
        if last_seq_no is not None and (type(last_seq_no) is not int or last_seq_no < 0):
            return False
        return (self.key == key and (beacon is None or self.beacon == beacon)
                and (last_seq_no is None or self.seq_no > last_seq_no)
                and A.schnorr_verify(self.key, self.digest(), self.signature))


@dataclass(frozen=True)
class MarketLeaf:
    market_id: int
    base: bytes
    quote: bytes
    mark: int
    twap60: int
    i_fund: int
    decimals: int
    flags: int

    def __post_init__(self):
        check_market(self.market_id, self.base, self.quote, self.decimals)
        check_int("mark", self.mark, 1, MAX_PRICE)
        check_int("twap60", self.twap60, 1, MAX_PRICE)
        check_int("i_fund", self.i_fund, -MAX_FUND, MAX_FUND)
        check_int("flags", self.flags, 0, SESSION_OPEN | FEED_HALTED)

    def preimage(self):
        return _LEAF.pack(0, self.market_id, self.base, self.quote, self.mark,
                          self.twap60, self.i_fund.to_bytes(16, "little", signed=True),
                          self.decimals, self.flags)

    @classmethod
    def decode(cls, data):
        check_bytes("market leaf", data, LEAF_LEN)
        tag, mid, base, quote, mark, twap, fund, decimals, flags = _LEAF.unpack(data)
        if tag != 0:
            raise ValueError("wrong leaf prefix")
        return cls(mid, base, quote, mark, twap, int.from_bytes(fund, "little", signed=True),
                   decimals, flags)

    def matches(self, descriptor):
        return (self.market_id == descriptor.market_id and self.base == descriptor.base
                and self.quote == descriptor.quote and self.decimals == descriptor.decimals)


def _node(left, right):
    return sha256(b"\x01" + left + right).digest()


class MarketTree:
    """Build from market leaves or from catalog descriptors. Proofs run bottom up."""

    def __init__(self, leaves):
        level = [bytes(32)] * (1 << DEPTH)
        self._indices = set()
        for leaf in leaves:
            if leaf.market_id in self._indices:
                raise ValueError("duplicate market_id")
            self._indices.add(leaf.market_id)
            level[leaf.market_id] = sha256(leaf.preimage()).digest()
        self._levels = [level]
        for _ in range(DEPTH):
            level = [_node(level[i], level[i + 1]) for i in range(0, len(level), 2)]
            self._levels.append(level)
        self.root = level[0]

    def proof(self, market_id):
        check_int("market_id", market_id, 0, (1 << DEPTH) - 1)
        if market_id not in self._indices:
            raise ValueError("unallocated market")
        return tuple(self._levels[i][(market_id >> i) ^ 1] for i in range(DEPTH))


def verify_proof(leaf, proof, root):
    """Check inclusion only. Pin the catalog identity separately with matches()."""
    if not isinstance(proof, (tuple, list)) or len(proof) != DEPTH:
        return False
    h = sha256(leaf.preimage()).digest()
    for bit, sibling in enumerate(proof):
        if not isinstance(sibling, bytes) or len(sibling) != 32:
            return False
        h = _node(sibling, h) if (leaf.market_id >> bit) & 1 else _node(h, sibling)
    return h == root


def verify_market(attestation, key, leaf, proof, descriptor, catalog_proof, catalog_root,
                  *, beacon, last_seq_no=None):
    """Authenticate both openings against the same market identity."""
    return (attestation.beacon == beacon and leaf.matches(descriptor)
            and verify_proof(descriptor, catalog_proof, catalog_root)
            and verify_proof(leaf, proof, attestation.markets_root)
            and attestation.verify(key, last_seq_no=last_seq_no))


def median_leaf(leaves):
    """Aggregate five already verified observations from distinct signers.

    Callers must also enforce the spec's 120-second pairwise timestamp bound
    (|t_a - t_b| <= 120) before calling this helper.
    """
    if len(leaves) != 5 or any(not leaf.matches(leaves[0]) for leaf in leaves):
        raise ValueError("expected five verified leaves of the same market")
    flags = sum(bit for bit in (SESSION_OPEN, FEED_HALTED)
                if sum(bool(leaf.flags & bit) for leaf in leaves) >= 3)
    return replace(leaves[0], mark=sorted(leaf.mark for leaf in leaves)[2],
                   twap60=sorted(leaf.twap60 for leaf in leaves)[2],
                   i_fund=sorted(leaf.i_fund for leaf in leaves)[2], flags=flags)
